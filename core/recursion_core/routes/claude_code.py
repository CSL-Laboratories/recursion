"""Claude Code adapter: stream-json over stdio (CSL-797, candidate). See README.md.

Launch: ``claude -p --input-format stream-json --output-format stream-json --verbose --model <m>``.
One user message goes in as a JSONL line, stdin is closed, and stdout is read until the ``result``
envelope. The Claude subscription is used only here (Q12); other harnesses go through
``profile_route`` and ``subscription_routes``.

Typed limit signals read (field names from the PRODUCT.md 055cc7a5 11.2 records: ``rate_limit_event``
and ``api_error_params.rate_limit_info``; inner names marked unverified were not read from the
vendor's source):

* a ``rate_limit_event`` envelope whose ``rate_limit_info.status`` is ``"rejected"``;
* ``api_error_params.rate_limit_info`` on an error ``result`` envelope (a missing status there counts
  as rejected);
* an envelope-level typed ``error == "rate_limit"`` on an error result.

``system``/``api_retry`` is a typed ``retry`` event only. A 429 Claude is still retrying does not
open the breaker, including when that envelope carries ``rate_limit_info``. ``resetsAt`` is Unix
epoch seconds and is translated onto the breaker clock (``vendor_reset``) before it is stored.
``rateLimitType`` ``seven_day_opus`` and ``seven_day_sonnet`` are that family's window (model scope);
``five_hour``, ``seven_day``, ``seven_day_overage_included``, ``overage`` and any unlisted type stay
connection scope. Assistant and user message content is model payload and is
never inspected, so JSON or limit wording inside it cannot trip the breaker. Free text on an error
``result`` that only sounds like a quota is a SHORT_FAULT (grill Q23). Stderr is not read.

Usage (``routes/usage.py``): read from the ``result`` envelope only, by the names of the recorded fixture
``routes/engines/fixtures/claude_code/captured-2.1.326-not-signed-in.jsonl``: one real run of 2.1.326 that the
engine refused because it was not signed in; its figures and identifiers are stand-ins and its shape is exact.
The names read are ``usage.input_tokens``, ``usage.output_tokens``, ``usage.cache_read_input_tokens``,
``usage.cache_creation_input_tokens``, ``usage.output_tokens_details.thinking_tokens`` and ``total_cost_usd``.
Every run whose message was sent ends with ONE route event of kind ``usage``, span ``session_total`` (the route
sends one message per run and the result is its last report). Each count is ``observed``: a positive whole count
is ``known``, a written 0 a ``lower_bound`` of 0; ``output_tokens`` is a ``lower_bound``, the larger of
``output_tokens`` and ``thinking_tokens``, because the recording does not say whether one holds the other. The
cost is the engine's own estimate, ``modelled``: ``known`` when above 0, a ``lower_bound`` of 0 when 0. A field
that is absent, or is not a whole count (for the cost: not a finite JSON number of 0 or more), is ``unknown``,
never 0. When no figure at all is read (the run ended before its ``result``, or the result carries none of these
fields), every figure is ``unknown`` and ``not_read`` is ``no_report``. ``modelUsage`` (empty in the recording, so
the shape of its members is not seen), the usage of ``assistant`` envelopes and every other field are not read.
What the report of a successful run holds beyond these names is not verified.

Not signed in: on the subscription route, an ``assistant`` envelope whose own ``error`` is
``authentication_failed`` and whose ``is_api_error_message`` is true, followed by an error ``result`` that the
result alone files as ``engine_error``, is read as the run of an engine that is not signed in: the case the same
recorded fixture shows. That run is ``auth_failed`` and its detail is ``NOT_SIGNED_IN``, words that name the one
thing to do and hold no address and no code. Only those two fields of the envelope are read, not its message. On
any other route the same envelope leaves the result as it was (no such run is recorded), and every other result
is classified as before.
"""

from __future__ import annotations

import json
import math
import sys

from recursion_core.routes import contract as c
from recursion_core.routes import usage as u
from recursion_core.routes.base import RouteAdapter, scalar
from recursion_core.routes.launch import child_env

TYPE_CHECKING = False
if TYPE_CHECKING:
    from recursion_core.routes._mcp_inject import EphemeralMcpConfig

# The owner, Nov 7 ~6:34pm PST (correction to the Nov 8 briefing; replaces "refuse --bare, clear apiKeyHelper,
# CLAUDE_CODE_OAUTH_TOKEN and CLAUDE_CODE_SIMPLE"): launch the unmodified ``claude`` binary; each run uses
# the route the user picked and only that run's environment changes; nothing removes a sign-in method
# from every run. Recursion never edits the user's Claude Code settings or credential files, never sets
# DISABLE_LOGIN_COMMAND, and never sets, stores or reads CLAUDE_CODE_OAUTH_TOKEN itself.
#
# Subscription route: dropped for this run only, because they ignore or outrank the sign-in. The
# federation variable names are not in repository evidence; any name not on the allowlist is dropped
# anyway, so an unlisted federation variable never reaches a subscription run.
SUBSCRIPTION_DROP_ENV = (
    "CLAUDE_CODE_SIMPLE", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
)
# The user's own sign-in and config location, passed through untouched on every route (name copied, value
# never inspected, logged or stored). No route drops CLAUDE_CODE_OAUTH_TOKEN.
USER_KEEP_ENV = ("CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR")
SUBSCRIPTION_KEEP_ENV = USER_KEEP_ENV
# API-key route: the user's key outranks the sign-in by the engine's own precedence, so only the bearer
# token and the cloud switches stay out of this run. The key comes from custody (ANTHROPIC_API_KEY) or the
# user's own apiKeyHelper.
API_KEY_DROP_ENV = ("ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
                    "CLAUDE_CODE_USE_FOUNDRY")
# Kept for callers that import the old name; it now means "names an API-key run does not inherit from the
# parent" (its own key comes from custody instead).
CLAUDE_CREDENTIAL_ENV = API_KEY_DROP_ENV + ("ANTHROPIC_API_KEY",)
API_KEY_HELPER_STATES = ("absent", "present")
# Passthrough route: the method the user picked gets its own variables for this run, and nothing else from
# the daemon's environment (no other engine's key, no stray ANTHROPIC_API_KEY that would move the run to the
# API meter; PRODUCT.md 3.4 S8, 11.5). Names are from Claude Code's public docs (code.claude.com/docs/en/
# amazon-bedrock, google-vertex-ai, microsoft-foundry, llm-gateway; retrieved 2026-11-09), not from engine
# source. A method not listed here is refused, never widened to the whole environment.
PASSTHROUGH_METHOD_ENV = {
    "bedrock": ("CLAUDE_CODE_USE_BEDROCK", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK", "AWS_CONFIG_FILE",
                "AWS_SHARED_CREDENTIALS_FILE", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION",
                # AWS SDK web-identity role (EKS IRSA and similar); names from the AWS SDKs and Tools
                # reference guide, "Assume role credential provider" (retrieved 2026-11-09).
                "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_SESSION_NAME"),
    "vertex": ("CLAUDE_CODE_USE_VERTEX", "CLOUD_ML_REGION", "ANTHROPIC_VERTEX_PROJECT_ID", "ANTHROPIC_VERTEX_BASE_URL",
               "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT"),
    "foundry": ("CLAUDE_CODE_USE_FOUNDRY", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_AUTH_TOKEN",
                "ANTHROPIC_FOUNDRY_RESOURCE", "ANTHROPIC_FOUNDRY_BASE_URL"),
    "gateway": ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS"),
}
# Per-model Vertex region overrides (VERTEX_REGION_CLAUDE_<model>) are a documented name family.
PASSTHROUGH_METHOD_PREFIX = {"vertex": ("VERTEX_REGION_CLAUDE_",)}
# The variables that make the run actually use the picked method. Without them claude falls back to the
# user's sign-in, so a route labelled Bedrock or gateway would bill the subscription (and a gateway would
# be handed the sign-in): refused before launch instead.
PASSTHROUGH_METHOD_REQUIRED = {
    "bedrock": ("CLAUDE_CODE_USE_BEDROCK",),
    "vertex": ("CLAUDE_CODE_USE_VERTEX",),
    "foundry": ("CLAUDE_CODE_USE_FOUNDRY",),
    "gateway": ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"),
}
# A CLAUDE_CODE_USE_* switch counts as on only for a clearly true value; anything else ("off", "no", a
# typo) is refused, since claude would read it as off and bill the sign-in under a cloud label (fail closed).
# The child receives the stripped lowercase spelling. Claude Code's bool parser accepts 1 / true / yes / on
# (decoded 2.1.169 env schema, https://github.com/wtfwhs/tengu-decoded blob versions/2.1.169/environment-variables.md,
# retrieved 2026-11-09). Padding or capitals are not passed through unchanged. The parent env is not edited.
_SWITCH_ON = ("1", "true", "yes", "on")
# rateLimitType from the Claude Code 2.1.205 schema quoted in
# https://github.com/meawoppl/rust-code-agent-sdks/pull/180 (extracted from the CLI binary) and from
# anthropics/claude-code#50518. Retrieved 2026-11-09. The two family windows are per model family;
# every other listed type, and any type not listed, is the login's window.
_MODEL_FAMILY = {"seven_day_opus": "opus", "seven_day_sonnet": "sonnet"}
_ERROR_SUBTYPES = frozenset((
    "success", "error", "error_during_execution", "error_max_turns",
    "error_max_budget_usd", "error_max_structured_output_retries",
))
USAGE_SOURCE = "claude.result"  # the envelope whose usage is read (see the module text)
# The result envelope's usage fields, by the recorded fixture's own names (engines/fixtures/claude_code; each
# is pinned against that file by routes/tests/test_usage_claude_code_recorded.py).
RESULT_USAGE = "usage"
RESULT_COST = "total_cost_usd"
RESULT_COUNTS = {"input_tokens": "input_tokens", "cache_read_tokens": "cache_read_input_tokens",
                 "cache_write_tokens": "cache_creation_input_tokens"}
RESULT_OUTPUT = "output_tokens"
RESULT_REASONING = ("output_tokens_details", "thinking_tokens")
# The not-signed-in run, by the same recorded fixture's own fields (the assistant envelope's ``error`` and
# ``is_api_error_message``; pinned by routes/tests/test_claude_code_not_signed_in.py).
NOT_SIGNED_IN_ERROR = "authentication_failed"
NOT_SIGNED_IN = ("Claude Code is not signed in on this machine. Sign in to Claude Code yourself, "
                 "then start the run again.")


def _finite_scalar(value: object) -> object:
    out = scalar(value)
    if type(out) is float and not math.isfinite(out):
        return None
    return out


def _method_var_missing(name: str, value: object) -> bool:
    if type(value) is not str:
        return True
    value = value.strip()
    if name.startswith("CLAUDE_CODE_USE_"):
        return value.lower() not in _SWITCH_ON
    return value.lower() in ("", "0", "false")  # a gateway URL or token: set, and not a placeholder off value


class ClaudeCodeAdapter(RouteAdapter):
    engine = "claude_code"

    def __init__(self, *args, binary: str = "claude", admission=None, require_admission: bool = False,
                 serving_guard=None, quota_broker=None, airlock=None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._admission, self._require_admission = admission, require_admission
        self._serving_guard, self._quota_broker, self._airlock = serving_guard, quota_broker, airlock
        # Anthropic's own binary, unmodified: no wrapper name here. Its exact path, hash and version are
        # the R2a launch check's job (CSL-732), not this adapter's.
        from recursion_core.routes import _fleet_drivers as fleet
        if (
            type(binary) is not str
            or not binary.strip()
            or binary.startswith("-")
            or fleet._CONTROL.search(binary)
            or fleet._SURROGATE.search(binary)
            or not (
                binary.replace("\\", "/").rsplit("/", 1)[-1].lower() in ("claude", "claude.exe")
                if sys.platform == "win32"
                else binary.rsplit("/", 1)[-1] == "claude"
            )
        ):
            raise ValueError("Claude Code routes launch the claude binary itself")
        self._binary = binary

    def wire_probe(self, binary_path, *, pinned_fingerprints, pinned_schema_epoch, **kwargs):
        from recursion_core.fleet.wire_admission import probe_cli_binary
        return probe_cli_binary(binary_path, adapter_name=self.engine, pinned_fingerprints=pinned_fingerprints,
                                pinned_schema_epoch=pinned_schema_epoch, **kwargs)

    def check_serving_config(self, config):
        from recursion_core.routes.local_serving_guard import check
        guard = self._serving_guard or check
        return getattr(guard, "check", guard)(config)

    def check_acp_bridge(self, headers=None, body=None, *, session_id=None, transport_kind="loopback", stateless=False):
        from recursion_core.routes.acp_adapter import validate_mcp_causal_request
        return validate_mcp_causal_request(headers, body, session_id=session_id, transport_kind=transport_kind,
                                           stateless=stateless)

    def _check_admission(self, request):
        if self._require_admission or request.get("require_admission"):
            from recursion_core import fleet
            from recursion_core.fleet.wire_admission import verify_admission
            admission: fleet.AdmissionDecision | None = request.get("admission") or self._admission
            verify_admission(admission, self.engine)

    def _acquire_slot(self, airlock, agent_id, target_ref, broker, quota_key):
        if airlock is not None:
            from recursion_core.fleet import taint_airlock
            if not agent_id:
                raise taint_airlock.TaintAirlockError(taint_airlock.E_AIRLOCK_FENCED, "missing agent")
            airlock.check_turn(agent_id)
            airlock.check_egress(agent_id, channel="route", target_ref=target_ref or self.engine)
        if broker is not None:
            from recursion_core.fleet import quota_broker
            if not quota_key:
                raise quota_broker.QuotaBrokerError(quota_broker.E_QUOTA_NO_CREDENTIAL)
            broker.acquire_slot(quota_key)
        return broker, quota_key

    def _duplex_permission(self, frames, frame, target_ref, handler):
        from recursion_core.fleet import wire_admission as wire
        params = frame.get("request", frame)
        if not isinstance(params, dict):
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "invalid permission request")
        if frame["type"] == "control_request" and params.get("subtype") != "can_use_tool":
            return
        card = wire.build_permission_effect_card(params, adapter_name=self.engine, target_ref=target_ref)
        allowed = handler is not None and handler(card) == "approve"
        if hasattr(frames, "respond"):
            answer = {"behavior": "allow", "updatedInput": params.get("input", {})} if allowed else {
                "behavior": "deny", "message": "Permission denied"}
            frames.respond(dict(type="control_response", response=dict(
                subtype="success", request_id=frame.get("request_id"), response=answer)))
        if not allowed:
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "permission denied")

    def drive_duplex(self, frames, *, exit_code: int = 0, admission=None, quota_key=None, agent_id=None,
                     target_ref="", permission_handler=None, airlock=None, quota_broker=None):
        from recursion_core.routes.acp_adapter import run_claude_duplex
        return run_claude_duplex(self, frames, exit_code=exit_code, admission=admission, quota_key=quota_key,
                                 agent_id=agent_id, target_ref=target_ref, permission_handler=permission_handler,
                                 airlock=airlock, quota_broker=quota_broker)

    def argv(self, request: dict) -> list[str]:
        self._check_admission(request)
        if request.get("serving_config") is not None or request.get("acp_causal") is not None:
            from recursion_core.routes.acp_adapter import claude_launch_checks
            claude_launch_checks(self, request)
        route = request["route"]
        kind = route["connection"]["kind"]
        bare = route.get("bare", False)
        if bare is not True and bare is not False:
            raise c.RouteError(c.REQUEST_INVALID, "route.bare")
        if bare and kind == "subscription":
            # --bare ignores the sign-in. API-key and other user-picked built-in methods may use it.
            raise c.RouteError(c.LAUNCH_REFUSED, "--bare ignores the sign-in: not on the subscription route")
        if kind == "subscription":
            self._check_api_key_helper(route)
        from recursion_core.routes import _fleet_drivers as fleet
        model = fleet.validate_model(route["model"])
        # --verbose: stream-json output in print mode is documented to need it (unverified on this box).
        return [self._binary, *(["--bare"] if bare else []), "-p", "--input-format", "stream-json",
                "--output-format", "stream-json", "--verbose", "--model", model]

    def apply_mcp_argv(self, argv: list[str], mcp_inj: EphemeralMcpConfig) -> list[str]:
        if not mcp_inj.active or mcp_inj.config_path is None:
            return list(argv)
        from recursion_core.routes._mcp_inject import apply_claude_mcp_argv

        return apply_claude_mcp_argv(argv, mcp_inj.config_path)

    def env(self, request: dict) -> dict[str, str]:
        conn = request["route"]["connection"]
        kind = conn["kind"]
        if kind == "subscription":
            return child_env(self._parent_env, extra_names=SUBSCRIPTION_KEEP_ENV, never=SUBSCRIPTION_DROP_ENV)
        if kind == "api_key":
            never = API_KEY_DROP_ENV + ("ANTHROPIC_API_KEY",)
            if conn.get("key_source") == "api_key_helper":
                # The user's own apiKeyHelper in their settings supplies the key; Recursion adds none.
                return child_env(self._parent_env, extra_names=USER_KEEP_ENV, never=never)
            cred = self.credential(request, ("ANTHROPIC_API_KEY",))
            return child_env(self._parent_env, extra_names=USER_KEEP_ENV, never=never, credential=cred)
        if kind == "passthrough":
            # Cloud providers (Bedrock, Vertex, Foundry) or a gateway the user picked: that method's own
            # variables pass through for this run, with the user's own sign-in and config location.
            # CLAUDE_CODE_USE_* is copied as its stripped lowercase spelling so the child sees 1/true/yes/on.
            method = conn.get("method")
            names = PASSTHROUGH_METHOD_ENV.get(method) if isinstance(method, str) else None
            if names is None:
                raise c.RouteError(c.LAUNCH_REFUSED, f"passthrough method {scalar(method)} has no listed variables")
            missing = [n for n in PASSTHROUGH_METHOD_REQUIRED[method]
                       if _method_var_missing(n, self._parent_env.get(n))]
            if missing:
                raise c.RouteError(c.LAUNCH_REFUSED, f"passthrough method {method} needs {', '.join(missing)} "
                                   "set; without it the run would use the sign-in instead")
            safe_parent = {k: v for k, v in self._parent_env.items() if type(k) is str}
            prefixes = PASSTHROUGH_METHOD_PREFIX.get(method, ())
            names += tuple(sorted(
                n for n in safe_parent if prefixes and n.startswith(prefixes)
            ))
            env = child_env(safe_parent, extra_names=USER_KEEP_ENV + names)
            for name in list(env):
                if name.startswith("CLAUDE_CODE_USE_") and type(env[name]) is str:
                    env[name] = env[name].strip().lower()
            return env
        raise c.RouteError(c.LAUNCH_REFUSED, f"connection kind {kind} not supported for claude_code")

    @staticmethod
    def _check_api_key_helper(route: dict) -> None:
        """An apiKeyHelper in the user's settings outranks the sign-in: show it and let the user pick.

        The surface reports whether the user's settings carry one (``route.api_key_helper``); this adapter
        never opens the settings. Present, or not reported, is a typed question, not a silent override.
        The user answers with ``route.billing_ack = "api_key_helper"`` (run anyway, billing their API key)
        or by picking the API-key route.
        """
        state = route.get("api_key_helper")
        if state is not None and state not in API_KEY_HELPER_STATES:
            raise c.RouteError(c.REQUEST_INVALID, "route.api_key_helper")
        if state == "absent":
            return
        if state == "present" and route.get("billing_ack") == "api_key_helper":
            return
        if state == "present":
            why = ("your Claude Code settings carry an apiKeyHelper, which outranks the sign-in: "
                   "this run would bill your API key")
        else:
            why = ("whether your Claude Code settings carry an apiKeyHelper was not reported; if they do, "
                   "this run would bill your API key")
        raise c.RouteError(c.ROUTE_CHOICE_REQUIRED, why + "; choose: run anyway "
                           "(billing_ack=api_key_helper), the API-key route, or cancel")

    def drive(self, process, request, deadline_at, events):
        self._check_admission(request)
        from recursion_core.routes import acp_adapter as acp
        rid, model = request["request_id"], request["route"]["model"]
        conn = c.connection_key(request["route"])
        if (frames := request.get("duplex_frames")) is not None:
            acp.claude_launch_checks(self, request)
            tr = self.drive_duplex(frames, exit_code=request.get("exit_code", 0), admission=request.get("admission"),
                                   quota_key=request.get("quota_key", conn), agent_id=request.get("agent_id"),
                                   airlock=request.get("airlock"), quota_broker=request.get("quota_broker"),
                                   target_ref=request.get("target_ref", ""),
                                   permission_handler=request.get("permission_handler"))
            return acp.frame_result(process, rid, tr, events, adapter=self, model=model)
        broker, qkey = acp.claude_live_preflight(self, request, conn)
        try:
            res = self._live_turn(process, request, deadline_at, events, rid, model, conn)
        except BaseException:
            acp.claude_live_postflight(broker, qkey, exc=True)
            raise
        acp.claude_live_postflight(broker, qkey, res)
        return res

    def _live_turn(self, process, request, deadline_at, events, rid, model, conn):
        process.send(json.dumps({"type": "user", "message": {"role": "user", "content": [
            {"type": "text", "text": request["prompt"]}]}}))
        unread = result_usage_event(None, conn, model)
        seen: dict = {"subscription": request["route"]["connection"]["kind"] == "subscription"}
        try:
            process.close_stdin()
            res = self._until_result(process, rid, model, deadline_at, events, seen)
        except BaseException:
            events.append(unread)  # a deadline or a protocol error: its result reads ``events``
            raise
        if res["code"] == c.ENGINE_ERROR and seen.get("not_signed_in"):
            res = c.result(rid, c.AUTH_FAILED, events=res["events"], detail=NOT_SIGNED_IN)
        res["events"].append(result_usage_event(seen.get("result"), conn, model))
        return res

    def _until_result(self, process, rid, model, deadline_at, events, seen):
        limit = None
        while True:
            msg = self.read_message(process, deadline_at)
            if msg is None:
                if limit is not None:
                    return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail="exit after limit")
                return c.result(rid, c.ENGINE_EXITED, events=events, detail="stdout closed before result")
            kind, sub = msg.get("type"), msg.get("subtype")
            if kind == "assistant" and seen["subscription"] and _not_signed_in(msg):
                seen["not_signed_in"] = True  # see the module text, "Not signed in"
            if kind == "system" and sub == "api_retry":
                events.append(c.event("retry", "claude.system.api_retry", {
                    k: _finite_scalar(msg.get(k)) for k in ("attempt", "max_retries", "retry_delay_ms", "error_status", "error")}))
                # Not booked. A retry Claude is still attempting is not a rejected plan limit, even when
                # the envelope carries rate_limit_info (11.2: a throttle is not a connection-wide limit).
            elif kind == "rate_limit_event":
                info = msg.get("rate_limit_info")
                events.append(c.event("usage", "claude.rate_limit_event", _info_fields(info)))
                limit = _rejected(info, "claude.rate_limit_event", self.vendor_reset) or limit
            elif kind == "result":
                seen["result"] = msg
                return _classify_result(rid, msg, limit, events, model, self.vendor_reset)
            # assistant / user / other system envelopes: model payload or progress, never classified


def result_usage_event(envelope: object, connection_id: str, model: str | None) -> dict:
    """The run's ONE usage event, span ``session_total``, read from its ``result`` envelope (``None`` when the
    run ended before one came); see the module text for what each figure means."""

    envelope = envelope if isinstance(envelope, dict) else {}
    usage = envelope.get(RESULT_USAGE)
    usage = usage if isinstance(usage, dict) else {}
    details = usage.get(RESULT_REASONING[0])
    reasoning = u.whole(details.get(RESULT_REASONING[1])) if isinstance(details, dict) else None
    parts = [n for n in (u.whole(usage.get(RESULT_OUTPUT)), reasoning) if n is not None]
    counts = {name: _count(usage.get(field)) for name, field in RESULT_COUNTS.items()}
    counts["output_tokens"] = u.measure(max(parts), "lower_bound", "observed") if parts else u.unknown()
    counts["reasoning_tokens"] = _count(reasoning)
    p = u.payload(connection_id, model, "session_total", counts, _cost(envelope.get(RESULT_COST)))
    if all(p[name] == u.unknown() for name in (*u.COUNTS, "cost_usd")):
        return u.unread(USAGE_SOURCE, connection_id, model, "session_total", "no_report")
    return u.event(USAGE_SOURCE, {"session_total": p})


def _count(value: object) -> dict:
    number = u.whole(value)
    if number is None:
        return u.unknown()
    return u.measure(number, "known" if number > 0 else "lower_bound", "observed")


def _cost(value: object) -> dict:
    """``total_cost_usd``, the engine's own estimate: a finite JSON number of 0 or more, else ``unknown``."""

    if type(value) is int:
        number = u.whole(value)
    elif type(value) is float and math.isfinite(value) and value >= 0:
        number = value
    else:
        number = None
    if number is None:
        return u.unknown()
    return u.measure(number, "known" if number > 0 else "lower_bound", "modelled")


def _not_signed_in(msg: dict) -> bool:
    """Only the envelope's own ``error`` and ``is_api_error_message`` are read, not its message."""

    return msg.get("error") == NOT_SIGNED_IN_ERROR and msg.get("is_api_error_message") is True


def _info_fields(info: object) -> dict:
    if not isinstance(info, dict):
        return {}
    return {k: _finite_scalar(info.get(k)) for k in ("status", "resetsAt", "rateLimitType")}


def _rejected(info: object, source: str, translate) -> dict | None:
    if not isinstance(info, dict) or info.get("status") != "rejected":
        return None
    try:
        reset = translate(info.get("resetsAt"))
    except OverflowError:
        reset = None
    rl_type = info.get("rateLimitType")
    family = _MODEL_FAMILY.get(rl_type) if type(rl_type) is str else None
    if isinstance(family, str):
        # The family token, not the requested model id: a later Opus id shares the Opus window.
        return c.limit_signal("model", source, model=family, reset_at=reset)
    return c.limit_signal("connection", source, reset_at=reset)


def _rate_limit_info(params: object, source: str, translate) -> dict | None:
    if not isinstance(params, dict) or not isinstance(params.get("rate_limit_info"), dict):
        return None
    info = dict(params["rate_limit_info"])
    info.setdefault("status", "rejected")  # present on a rejected result even without a status (D2-17)
    return _rejected(info, source, translate)


def _classify_result(rid: str, msg: dict, limit: dict | None, events: list, model: str, translate) -> dict:
    if msg.get("is_error") is not True and msg.get("subtype") == "success":
        text = msg.get("result")
        return c.result(rid, None, text=text if isinstance(text, str) else "", events=events)
    limit = _rate_limit_info(msg.get("api_error_params"), "claude.result.rate_limit_info", translate) or limit
    if limit is None and msg.get("error") == "rate_limit":
        limit = c.limit_signal("connection", "claude.result.error")
    if limit is not None:
        return c.result(rid, c.PLAN_LIMIT, limit=limit, events=events, detail="typed limit")
    # Auth error names and api_error_status are unverified field names.
    err = msg.get("error")
    if err in ("authentication_failed", "oauth_token_expired") or msg.get("api_error_status") == 401:
        detail = err if err in ("authentication_failed", "oauth_token_expired") else "401"
        return c.result(rid, c.AUTH_FAILED, events=events, detail=detail)
    text = msg.get("result")
    errors = msg.get("errors")
    if c.sounds_like_quota(text) or any(c.sounds_like_quota(e) for e in (errors if isinstance(errors, list) else []) if isinstance(e, str)):
        return c.result(rid, c.SHORT_FAULT, events=events, detail=f"untyped quota-like text on {model}")
    sub = msg.get("subtype")
    detail = sub if type(sub) is str and sub in _ERROR_SUBTYPES else "error"
    return c.result(rid, c.ENGINE_ERROR, events=events, detail=detail)
