"""Codex adapter: ``codex app-server``, JSON-RPC over JSONL on stdio (CSL-797, candidate). See README.md.

One stdio worker per request: ``initialize`` / ``initialized``, ``account/rateLimits/read``,
``thread/start``, ``turn/start``, then notifications until ``turn/completed``; stdin is closed at the
end.

Verified against the installed protocol (lane DRIVER-CX, Nov 14, 2026): every method this adapter sends
or handles, and every field it sends or reads, is in the schema that ``codex-cli 0.160.0`` generates for
itself (``codex app-server generate-json-schema``), recorded in
``routes/engines/fixtures/codex/app-server-0.160.0.json`` and checked by
``routes/tests/test_codex_protocol.py``: the methods ``initialize``, ``initialized``,
``account/rateLimits/read``, ``thread/start``, ``turn/start``, ``account/rateLimits/updated``,
``item/completed``, ``turn/completed`` and ``thread/tokenUsage/updated``; ``clientInfo.name`` and ``.version``; the snapshot's
``limitId``, ``primary`` and ``secondary`` and a window's ``usedPercent`` and ``resetsAt``; ``model``,
``thread.id``, ``threadId`` and a text input's ``type`` and ``text``; a turn's ``status`` (``completed``,
``interrupted``, ``failed``, ``inProgress``) and ``error.codexErrorInfo``, whose values include
``usageLimitExceeded`` and ``unauthorized``; an item's ``type`` (``agentMessage``) and ``text``; a token update's ``tokenUsage.last`` and ``.total`` and, in each, ``inputTokens``, ``cachedInputTokens``,
``cacheWriteInputTokens``, ``outputTokens`` and ``reasoningOutputTokens``. Three
things the schema does not settle stay unverified and are marked where they are used: the name of the
credential-wide bucket (``limitId`` is free text), where a JSON-RPC error carries ``codexErrorInfo``
(the schema types ``error.data`` as any value), and the unit of ``resetsAt`` (an integer; read as Unix
seconds).

Typed limit signals:

* ``account/rateLimits/read`` result and ``account/rateLimits/updated`` notifications: a window whose
  ``usedPercent`` is at least 100 is a limit, with its ``resetsAt`` (translated from Unix epoch onto
  the breaker clock). Codex's default bucket (``limitId`` ``codex``) is credential-wide. Any other
  ``limitId`` is the breaker model key itself: the requested route model is not used, so a notice for
  one bucket does not fence a different model.
* R3 finding 4 (the owner, D0, Nov 12: "take the stricter, fail-closed option that the reviewer's test
  already encodes"): an ``api_key`` route ignores exactly one error of the rate-limit read, the one whose
  message is ``CHATGPT_AUTH_REQUIRED`` byte for byte and which carries no typed ``codexErrorInfo``;
  that text is in the installed binary (the fixture's ``binary_literals``). Every other error of that
  read is classified as on any route: ``usageLimitExceeded`` is ``plan_limit``, ``unauthorized`` is
  ``auth_failed``, EOF is ``engine_exited``. Nothing is written after an EOF. The ignored error is
  recorded as a fixed event, never with its text, because an upstream message can echo the key.
* a JSON-RPC error, or a failed turn, whose typed ``codexErrorInfo`` is ``usageLimitExceeded``. A null
  or empty ``codexErrorInfo`` on the error itself does not hide a typed one in its ``data``.

Usage (``routes/usage.py``): each ``thread/tokenUsage/updated`` notification becomes ONE route event of kind
``usage`` with two event.v1 payloads keyed by span: ``turn`` from ``tokenUsage.last`` and ``session_total`` from
``tokenUsage.total``. Each count is ``observed``: a positive whole count is ``known``; a written 0 is a
``lower_bound`` of 0 (the schema requires the integer and does not say that 0 means none); ``output_tokens`` is a
``lower_bound``, the larger of ``outputTokens`` and ``reasoningOutputTokens``, because the schema does not say
whether ``outputTokens`` holds the reasoning that event.v1 counts inside it; ``cacheWriteInputTokens`` is optional
and ``unknown`` when absent; a count that is not a whole number from 0 to ``usage.MAX_EXACT`` is ``unknown``. The
cost is ``unknown``: Codex reports no money here. The model is the route's (the notification names none);
``totalTokens``, ``modelContextWindow``, ``threadId`` and ``turnId`` are not read. Whether the update comes once
per model call or once per turn the schema does not say. A turn that ends with no update gives one
``session_total`` event with every count ``unknown`` (``not_read`` ``no_report``), never a 0.

A hold and a stop use the schema's own calls (``INTERRUPT_METHOD`` ``turn/interrupt`` with ``threadId`` and
``turnId``; ``STEER_METHOD`` ``turn/steer`` with ``threadId``, ``expectedTurnId`` and ``input``); this adapter
builds their params (``interrupt_params``, ``steer_params``) and sends neither on this road.

Any other error is ``engine_error``, and its detail is a ``CodexErrorInfo`` name the protocol defines
(``ERROR_INFO_NAMES``), else the JSON-RPC integer code, else "error": an unrecorded name, the message
and ``data`` are engine text and never reach the result.

Agent message text is model payload and is never inspected. Free error text that only sounds like a
quota is a SHORT_FAULT (grill Q23).

B11 (CSL-783 F70, CSL-727 F19): the stdio worker is launched with ``-c check_for_update_on_startup=false``
(option name read from Codex source; see ``NO_UPDATE_OVERRIDE``) and this adapter starts nothing else: no updater, no ``codex update``. If the
app-server daemon mode is ever used, its config must hold ``updater.autoUpdateEnabled = false``;
``check_daemon_config`` refuses any other value, including a missing one.
"""

from __future__ import annotations

import json
import math

from recursion_core.routes import contract as c
from recursion_core.routes import usage as u
from recursion_core.routes.base import RouteAdapter, _Protocol, scalar
from recursion_core.routes.launch import child_env

TYPE_CHECKING = False
if TYPE_CHECKING:
    from recursion_core.routes._mcp_inject import EphemeralMcpConfig

# Never inherited by a Codex child (B1 note).
CODEX_CREDENTIAL_ENV = ("CODEX_API_KEY", "CODEX_ACCESS_TOKEN", "OPENAI_API_KEY")
# The only names an api_key route may select and custody may fill: the user's own API keys. CODEX_ACCESS_TOKEN
# is a sign-in token, not an API key; Codex uses its own CLI login only and Recursion holds no ChatGPT token
# (the owner, Nov 8; PRODUCT.md 3.3, O61), so it is scrubbed and never selectable.
CODEX_API_KEY_ENV = ("CODEX_API_KEY", "OPENAI_API_KEY")
# Top-level config key ``check_for_update_on_startup: Option<bool>`` (default true), read in openai/codex
# 8703d32bd0ea5cf26768859a3dd476df906ba053 codex-rs/config/src/config_toml.rs:533 and only consulted by the
# TUI's update check (codex-rs/tui/src/updates.rs:28, :153); no app-server source references the update
# check. A process-tree check on a real binary has not been run (hard rule 8).
NO_UPDATE_OVERRIDE = ("-c", "check_for_update_on_startup=false")
DEFAULT_LIMIT_ID = "codex"  # name of the credential-wide bucket (unverified: limitId is free text in 0.160.0)
_LIMIT_ERRORS = ("usageLimitExceeded",)  # CodexErrorInfo values (verified, 0.160.0)
# The schema's own calls for a stop and for one steer line (verified, 0.160.0); not sent on this road.
INTERRUPT_METHOD = "turn/interrupt"
STEER_METHOD = "turn/steer"
TOKEN_USAGE_METHOD = "thread/tokenUsage/updated"  # a server notification (verified, 0.160.0)
TOKEN_USAGE_SOURCE = "codex.thread/tokenUsage/updated"
_AUTH_ERRORS = ("unauthorized",)  # CodexErrorInfo values (verified, 0.160.0)
# Every CodexErrorInfo name 0.160.0 defines: its text values and the tags of its object variants (checked
# against the fixture by test_codex_protocol). Only these may become a result's detail.
ERROR_INFO_NAMES = frozenset((
    "contextWindowExceeded", "sessionBudgetExceeded", "usageLimitExceeded", "rateLimitExceeded",
    "flexUnavailable", "serverOverloaded", "cyberPolicy", "misalignmentPolicyViolation", "tooManyDenials",
    "internalServerError", "unauthorized", "badRequest", "threadRollbackFailed", "sandboxError", "other",
    "httpConnectionFailed", "responseStreamConnectionFailed", "responseStreamDisconnected",
    "responseTooManyFailedAttempts", "activeTurnNotSteerable",
))
# The one rate-limit read error an api_key route may ignore (R3 finding 4). Found byte for byte in the
# installed codex-cli 0.160.0 binary; its sibling for a session with no Codex login at all,
# "codex account authentication required to read rate limits", is NOT ignored.
CHATGPT_AUTH_REQUIRED = "chatgpt authentication required to read rate limits"
IGNORED_READ_EVENT = {"ignored": "chatgpt_auth_required"}  # fixed: no vendor text reaches an event


def daemon_config() -> dict:
    """The config Recursion passes if it ever runs the app-server daemon: the updater is off."""

    return {"updater": {"autoUpdateEnabled": False}}


def check_daemon_config(config: object) -> None:
    """Refuse to start a daemon unless ``updater.autoUpdateEnabled`` is explicitly ``False``."""

    updater = config.get("updater") if isinstance(config, dict) else None
    if not isinstance(updater, dict) or updater.get("autoUpdateEnabled") is not False:
        raise c.RouteError(c.LAUNCH_REFUSED, "codex daemon config must set updater.autoUpdateEnabled=false")


def _finite_scalar(value: object) -> object:
    out = scalar(value)
    if type(out) is float and not math.isfinite(out):
        return None
    return out


_MAX_EARLY_EVENTS = 4096


def _exe_stem(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower().rstrip(". ")
    for ext in (".exe", ".cmd", ".bat", ".ps1", ".com"):
        if base.endswith(ext):
            return base[:-len(ext)].rstrip(". ")
    return base


class CodexAdapter(RouteAdapter):
    engine = "codex"

    def __init__(self, *args, binary: str = "codex", daemon: dict | None = None, mode: str | None = None,
                 admission=None, require_admission: bool = False, serving_guard=None, blackboard=None,
                 arbitration=None, **kwargs) -> None:
        raw_bin = binary if type(binary) is str else ""
        tokens = raw_bin.split()
        first_stem = _exe_stem(tokens[0]) if tokens else ""
        last_base = raw_bin.replace("\\", "/").rsplit("/", 1)[-1].lower()
        last_stem = _exe_stem(last_base)
        removed_cmd = (
            last_stem == "codex-mcp-server"
            or first_stem == "codex-mcp-server"
            or ("mcp-server" in tokens[1:] and (first_stem == "codex" or " " in last_base or "\t" in last_base))
        )
        if mode == "mcp-server" or removed_cmd:
            from recursion_core.fleet.wire_admission import WireAdmissionError, E_WIRE_REMOVED_SURFACE
            raise WireAdmissionError(E_WIRE_REMOVED_SURFACE, "codex mcp-server is removed")
        from recursion_core.routes import _fleet_drivers as fleet
        if type(binary) is not str:
            raise ValueError("binary must be a non-empty string without control bytes")
        binary = fleet.validate_binary(binary, "")
        super().__init__(*args, **kwargs)
        self._admission, self._require_admission = admission, require_admission
        self._serving_guard, self._blackboard, self._arbitration = serving_guard, blackboard, arbitration
        if daemon is not None:
            check_daemon_config(daemon)
        self._binary, self._daemon = binary, daemon

    def wire_probe(self, binary_path, *, pinned_fingerprints, pinned_schema_epoch, **kwargs):
        from recursion_core.fleet.wire_admission import probe_cli_binary
        return probe_cli_binary(binary_path, adapter_name=self.engine, pinned_fingerprints=pinned_fingerprints,
                                pinned_schema_epoch=pinned_schema_epoch, **kwargs)

    def check_serving_config(self, config):
        from recursion_core.routes.local_serving_guard import check
        guard = self._serving_guard or check
        return getattr(guard, "check", guard)(config)

    def _check_admission(self, request):
        if self._require_admission or request.get("require_admission"):
            from recursion_core.fleet.wire_admission import verify_admission
            verify_admission(request.get("admission") or self._admission, self.engine)

    def _fleet_approval(self, frames, frame, handler):
        from recursion_core.fleet import wire_admission as wire
        params = frame.get("params", {})
        if not isinstance(params, dict):
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "invalid approval request")
        action, accept, decline = wire.CODEX_APPROVALS[frame["method"]]
        card = wire.build_permission_effect_card(params, adapter_name=self.engine, action=action,
                                                 target_ref=params.get("cwd", ""),
                                                 gate_kind="filesystem" if action == "file.patch" else "process")
        allowed = handler is not None and handler(card) == "approve"
        if hasattr(frames, "respond"):
            frames.respond(dict(id=frame["id"], result=dict(decision=accept if allowed else decline)))
        if not allowed:
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "approval denied")

    def _publish_result(self, board, lease, body, judge, passed, candidate_id=None):
        if board is not None:
            from recursion_core.fleet import blackboard
            if not isinstance(lease, blackboard.BBLease):
                raise blackboard.BlackboardError(blackboard.E_BB_LEASE)
            board.append("result", lease.author, body, lease=lease)
        if judge is not None:
            from recursion_core.fleet import arbitration
            judge(arbitration.OracleResult(self.engine, "wire", passed, False, candidate_id=candidate_id))

    def drive_fleet(self, frames, *, exit_code: int = 0, admission=None, approval_handler=None, blackboard_lease=None,
                    blackboard=None, arbitration=None, candidate_id=None):
        from recursion_core.routes.acp_adapter import run_codex_fleet
        return run_codex_fleet(self, frames, exit_code=exit_code, admission=admission,
                               approval_handler=approval_handler, blackboard_lease=blackboard_lease,
                               blackboard=blackboard, arbitration=arbitration, candidate_id=candidate_id)

    def argv(self, request: dict) -> list[str]:
        self._check_admission(request)
        if request.get("serving_config") is not None:
            from recursion_core.routes.acp_adapter import codex_live_preflight
            codex_live_preflight(self, request)
        return [self._binary, *NO_UPDATE_OVERRIDE, "app-server"]

    def apply_mcp_argv(self, argv: list[str], mcp_inj: EphemeralMcpConfig) -> list[str]:
        if not mcp_inj.active or mcp_inj.spec is None:
            return list(argv)
        from recursion_core.routes._mcp_inject import apply_codex_mcp_argv

        return apply_codex_mcp_argv(argv, mcp_inj.spec)

    def env(self, request: dict) -> dict[str, str]:
        cred = self.credential(request, CODEX_API_KEY_ENV)
        return child_env(self._parent_env, extra_names=("CODEX_HOME",), never=CODEX_CREDENTIAL_ENV, credential=cred)

    def drive(self, process, request, deadline_at, events):
        self._check_admission(request)
        from recursion_core.routes import acp_adapter as acp
        acp.codex_live_preflight(self, request)
        rid = request["request_id"]
        if (frames := request.get("fleet_frames")) is not None:
            tr = self.drive_fleet(frames, exit_code=request.get("exit_code", 0), admission=request.get("admission"),
                                  approval_handler=request.get("approval_handler"),
                                  blackboard_lease=request.get("blackboard_lease"),
                                  blackboard=request.get("blackboard"), arbitration=request.get("arbitration"),
                                  candidate_id=request.get("candidate_id"))
            return acp.frame_result(process, rid, tr, events, adapter=self, model=request["route"]["model"])
        res = self._drive_rpc(process, request, deadline_at, events, rid)
        acp.codex_live_postflight(self, request, rid, res)
        return res

    def _drive_rpc(self, process, request, deadline_at, events, rid):
        model = request["route"]["model"]
        rpc = _Rpc(self, process, deadline_at, events, model, c.connection_key(request["route"]))
        try:
            rpc.call("initialize", {"clientInfo": {"name": "recursion", "version": "0"}})
            rpc.notify("initialized")
            kind = request["route"]["connection"]["kind"]
            try:
                limits = rpc.call("account/rateLimits/read", {})
            except _RpcError as err:
                # ChatGPT auth is required for this read. An API-key session is rejected with wording
                # that sounds like a quota ("rate limits"), which would short-fault every such request
                # before a turn. Ignore that one exact error on an api_key route and continue; any
                # other error, typed or not, and EOF, are classified below (R3 finding 4).
                if kind != "api_key" or not _chatgpt_auth_required(err.error):
                    raise
                events.append(c.event("usage", "codex.account/rateLimits/read", dict(IGNORED_READ_EVENT)))
                limits = None
            limit = _exhausted(limits.get("rateLimits") if isinstance(limits, dict) else None,
                               "codex.account/rateLimits/read", events, self.vendor_reset)
            if limit is not None:
                return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail="limit before turn")
            thread = rpc.call("thread/start", {"model": model})
            thread_info = thread.get("thread") if isinstance(thread, dict) else None
            thread_id = thread_info.get("id") if isinstance(thread_info, dict) else None
            if not isinstance(thread_id, str):
                raise _Protocol("thread/start returned no thread id")
            rpc.thread_id = thread_id
            turn = rpc.call("turn/start", {"threadId": thread_id, "input": [{"type": "text", "text": request["prompt"]}]})
            rpc.turn_id = _turn_id(turn)
            rpc.turn_started = True
            return rpc.until_turn_completed(rid, turn_id=rpc.turn_id)
        except _RpcError as err:
            rpc.end_usage()
            return _classify_error(rid, err.error, rpc.limit, events, model)
        finally:
            rpc.end_usage()  # a deadline or a protocol error after the turn started: its result reads ``events``
            try:
                process.close_stdin()
            except OSError:
                pass  # the child's pipe is already gone; do not hide the drive error


class _RpcError(Exception):
    def __init__(self, error: dict) -> None:
        super().__init__(str(error.get("code")))
        self.error = error


def _turn_id(container: object) -> str | None:
    turn = container.get("turn") if isinstance(container, dict) else None
    tid = turn.get("id") if isinstance(turn, dict) else None
    return tid if isinstance(tid, str) and tid else None


def _param_id(params: object, key: str) -> str | None:
    val = params.get(key) if isinstance(params, dict) else None
    return val if isinstance(val, str) and val else None


def _matches_turn(turn_id: str | None, msg_turn_id: str | None) -> bool:
    return turn_id is None or msg_turn_id is None or msg_turn_id == turn_id


class _Rpc:
    def __init__(self, adapter: CodexAdapter, process, deadline_at: float, events: list, model: str,
                 connection_id: str) -> None:
        self.adapter, self.process, self.deadline_at = adapter, process, deadline_at
        self.events, self.model, self.connection_id = events, model, connection_id
        self.next_id, self.limit, self.text = 1, None, []
        self.thread_id: str | None = None
        self.turn_id: str | None = None
        self.turn_started = self.usage_seen = self.usage_ended = False
        self._early_events: list[dict] = []

    def _matches_scope(self, params: object, msg_turn_id: str | None = None) -> bool:
        th = _param_id(params, "threadId")
        if self.thread_id is not None and th is not None and th != self.thread_id:
            return False
        tu = msg_turn_id if msg_turn_id is not None else _param_id(params, "turnId")
        return _matches_turn(self.turn_id, tu)

    def end_usage(self) -> None:
        """Once, after a turn started: a turn that gave no token update leaves its figures ``unknown``."""

        if self.turn_started and not self.usage_seen and not self.usage_ended:
            self.events.append(u.unread(TOKEN_USAGE_SOURCE, self.connection_id, self.model, "session_total",
                                        "no_report"))
        self.usage_ended = self.turn_started

    def notify(self, method: str, params: dict | None = None) -> None:
        self.process.send(json.dumps({"method": method, **({"params": params} if params else {})}))

    def call(self, method: str, params: dict) -> object:
        rid, self.next_id = self.next_id, self.next_id + 1
        self.process.send(json.dumps({"id": rid, "method": method, "params": params}))
        try:
            while True:
                msg = self._next()
                msg_id = msg.get("id")
                if type(msg_id) is type(rid) and msg_id == rid and "method" not in msg:
                    if "error" in msg:
                        if not isinstance(msg["error"], dict):
                            raise _Protocol("JSON-RPC error must be an object")
                        raise _RpcError(msg["error"])
                    return msg.get("result")
                if (method == "turn/start" and "id" not in msg
                        and msg.get("method") in ("turn/completed", "item/completed", TOKEN_USAGE_METHOD)):
                    if len(self._early_events) >= _MAX_EARLY_EVENTS:
                        raise _Protocol("too many notifications before turn/start reply")
                    self._early_events.append(msg)
                else:
                    self._notification(msg)
        except _RpcError:
            if method == "turn/start" and self._early_events:
                early, self._early_events = self._early_events, []
                for ev in early:
                    if ev.get("method") == TOKEN_USAGE_METHOD and _param_id(ev.get("params"), "turnId") is None:
                        self._notification(ev)
            raise

    def until_turn_completed(self, rid: str, turn_id: str | None = None) -> dict:
        if turn_id is not None:
            self.turn_id = turn_id
        early, self._early_events = self._early_events, []
        idx = 0
        while True:
            if idx < len(early):
                msg = early[idx]
                idx += 1
            else:
                msg = self._next()
            if "id" not in msg and msg.get("method") == "turn/completed":
                params = msg.get("params")
                if not self._matches_scope(params, _turn_id(params)):
                    continue
                while idx < len(early):
                    rem = early[idx]
                    idx += 1
                    if rem.get("method") == TOKEN_USAGE_METHOD:
                        self._notification(rem)
                self.end_usage()
                turn = params.get("turn") if isinstance(params, dict) else None
                turn = turn if isinstance(turn, dict) else {}
                if turn.get("status") == "completed":
                    return c.result(rid, None, text="".join(self.text), events=self.events)
                error = turn.get("error") if isinstance(turn.get("error"), dict) else {}
                return _classify_error(rid, error, self.limit, self.events, self.model)
            self._notification(msg)

    def _next(self) -> dict:
        msg = self.adapter.read_message(self.process, self.deadline_at)
        if msg is None:
            raise _RpcError(dict(code="eof", message="app-server closed stdout", _eof=True))
        return msg

    def _notification(self, msg: dict) -> None:
        method, params = msg.get("method"), msg.get("params")
        params = params if isinstance(params, dict) else {}
        if "id" in msg and isinstance(method, str):  # a server request (e.g. an approval): not supported here
            raw_id = msg["id"]
            reply_id = raw_id if (type(raw_id) in (str, int) or (type(raw_id) is float and math.isfinite(raw_id))) else None
            self.process.send(json.dumps(dict(id=reply_id, error=dict(code=-32601, message="unsupported")),
                                         allow_nan=False))
            self.events.append(c.event("server_request_refused", "codex.jsonrpc", {"method": method}))
        elif method == "account/rateLimits/updated":
            self.limit = _exhausted(params.get("rateLimits"), "codex.account/rateLimits/updated",
                                    self.events, self.adapter.vendor_reset) or self.limit
        elif method == TOKEN_USAGE_METHOD:
            if self.thread_id is None or not self._matches_scope(params):
                return
            self.usage_seen = True
            self.events.append(token_usage_event(params, self.connection_id, self.model))
        elif method == "item/completed":
            if self.thread_id is None or not self._matches_scope(params):
                return
            item = params.get("item")
            item = item if isinstance(item, dict) else {}
            if item.get("type") == "agentMessage" and isinstance(item.get("text"), str):
                self.text.append(item["text"])  # model payload: kept as the answer, never classified


def _exhausted(snapshot: object, source: str, events: list, translate) -> dict | None:
    if not isinstance(snapshot, dict):
        return None
    windows = {name: snapshot.get(name) for name in ("primary", "secondary") if isinstance(snapshot.get(name), dict)}
    limit_id = snapshot.get("limitId")
    events.append(c.event("usage", source, {
        "limitId": _finite_scalar(limit_id),
        **{f"{name}.usedPercent": _finite_scalar(w.get("usedPercent")) for name, w in windows.items()},
    }))
    hit = []
    for window in windows.values():
        pct = window.get("usedPercent")
        try:
            if type(pct) in (int, float) and math.isfinite(pct) and pct >= 100:
                hit.append(window)
        except OverflowError:
            continue
    if not hit:
        return None
    resets = []
    for window in hit:
        epoch = window.get("resetsAt")
        try:
            if type(epoch) in (int, float) and math.isfinite(epoch):
                resets.append(epoch)
        except OverflowError:
            continue
    try:
        reset_at = translate(max(resets)) if resets else None
    except OverflowError:
        reset_at = None
    if isinstance(limit_id, str) and limit_id and limit_id != DEFAULT_LIMIT_ID:
        return c.limit_signal("model", source, model=limit_id, reset_at=reset_at)
    return c.limit_signal("connection", source, reset_at=reset_at)


def token_usage_event(params: object, connection_id: str, model: str | None) -> dict:
    """ONE ``thread/tokenUsage/updated`` notification as ONE usage event: ``turn`` from ``last``,
    ``session_total`` from ``total`` (see the module text for what each count means and what is not read)."""

    usage = params.get("tokenUsage") if isinstance(params, dict) else None
    usage = usage if isinstance(usage, dict) else {}
    return u.event(TOKEN_USAGE_SOURCE, {
        "turn": u.payload(connection_id, model, "turn", _breakdown(usage.get("last"))),
        "session_total": u.payload(connection_id, model, "session_total", _breakdown(usage.get("total"))),
    })


def _token_count(value: object) -> dict:
    number = u.whole(value)
    if number is None:
        return u.unknown()
    return u.measure(number, "known" if number > 0 else "lower_bound", "observed")


def _breakdown(breakdown: object) -> dict:
    """A ``TokenUsageBreakdown`` as event.v1 counts; not an object: every count ``unknown``."""

    if not isinstance(breakdown, dict):
        return {}
    parts = [n for n in (u.whole(breakdown.get("outputTokens")), u.whole(breakdown.get("reasoningOutputTokens")))
             if n is not None]
    return {
        "input_tokens": _token_count(breakdown.get("inputTokens")),
        "output_tokens": u.measure(max(parts), "lower_bound", "observed") if parts else u.unknown(),
        "reasoning_tokens": _token_count(breakdown.get("reasoningOutputTokens")),
        "cache_read_tokens": _token_count(breakdown.get("cachedInputTokens")),
        "cache_write_tokens": _token_count(breakdown.get("cacheWriteInputTokens")),
    }


def interrupt_params(thread_id: str, turn_id: str) -> dict:
    """The params of ``turn/interrupt`` (``TurnInterruptParams``)."""

    return {"threadId": thread_id, "turnId": turn_id}


def steer_params(thread_id: str, turn_id: str, text: str) -> dict:
    """The params of ``turn/steer`` (``TurnSteerParams``): one text line into the turn in flight."""

    return {"threadId": thread_id, "expectedTurnId": turn_id, "input": [{"type": "text", "text": text}]}


def _discriminant(info: object) -> object:
    """A tagged variant such as ``{"responseStreamDisconnected": {...}}`` reads as its tag, ``{}`` as None."""

    return next(iter(info), None) if isinstance(info, dict) else info


def _error_info(error: dict) -> object:
    """The typed ``codexErrorInfo`` of an error, or None. In a turn error the field is typed (0.160.0's
    ``TurnError``); in a JSON-RPC error the schema types ``data`` as any value, so both places are read
    (unverified): the error's own field first, then ``data``'s. A null or empty value in the first place
    names nothing, so it does not hide a typed value in the second (the #393 reads, GPT-6.1 Sol R2)."""

    data = error.get("data") if isinstance(error.get("data"), dict) else {}
    info = _discriminant(error.get("codexErrorInfo"))
    return _discriminant(data.get("codexErrorInfo")) if info in (None, "") else info


def _error_detail(info: object, code: object) -> str:
    """The detail of an engine_error result: a ``CodexErrorInfo`` name the protocol defines, else the
    JSON-RPC integer code, else "error". An unrecorded name, the message and ``data`` are engine text and
    never reach the result (the #393 reads, GPT-6.1 Sol R1)."""

    if isinstance(info, str) and info in ERROR_INFO_NAMES:
        return info
    return str(code) if type(code) is int else "error"


def _chatgpt_auth_required(error: dict) -> bool:
    """Exactly the rate-limit read's ChatGPT-auth error: that message and no typed info. (An EOF is never
    it: the EOF error is this module's own, with its own message.)"""

    return _error_info(error) is None and error.get("message") == CHATGPT_AUTH_REQUIRED


def _classify_error(rid: str, error: dict, limit: dict | None, events: list, model: str) -> dict:
    info = _error_info(error)
    if info in _AUTH_ERRORS:
        return c.result(rid, c.AUTH_FAILED, events=events, detail=str(info))
    if info in _LIMIT_ERRORS:
        return c.result(rid, c.PLAN_LIMIT, limit=limit or c.limit_signal("connection", f"codex.{info}"),
                        events=events, detail="typed limit")
    # A saved exhausted-bucket signal is a typed limit even when the turn then fails with untyped text.
    # Auth (above) keeps precedence. EOF after that signal is the same limit, not an exit.
    if limit is not None:
        return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events,
                        detail="exit after limit" if error.get("_eof") else "typed limit")
    if error.get("_eof"):
        return c.result(rid, c.ENGINE_EXITED, events=events, detail="stdout closed before turn/completed")
    if c.sounds_like_quota(error.get("message")):
        return c.result(rid, c.SHORT_FAULT, events=events, detail=f"untyped quota-like text on {model}")
    return c.result(rid, c.ENGINE_ERROR, events=events, detail=_error_detail(info, error.get("code")))
