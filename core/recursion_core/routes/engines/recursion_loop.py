"""Native direct streaming loop. Load turn dependencies only on first use."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
import contextlib
import json
import math
import sys
import threading
import time
import weakref

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
else:
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

from recursion_core.routes import contract as c
from recursion_core.routes.base import Credentials, RouteAdapter

__all__ = [
    "CombinedCancel", "DEFAULT_SYSTEM_PROMPT", "DEFAULT_WATERMARKS", "DirectLoopConfig",
    "DirectLoopSession", "ENGINE", "RecursionLoopAdapter", "ToolExecutor",
    "recursion_loop_factory", "run_direct_turn",
]

ENGINE = "recursion_loop"
DEFAULT_SYSTEM_PROMPT = "You are a direct local Recursion agentic loop."
_MAX_TURNS_CEILING = 32
_ALLOWED_API_KEY_ENVS = (
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY", "RECURSION_LOOP_API_KEY",
)
_SUCCESS_FINISH_REASONS = frozenset({"", "stop", "end_turn", "tool_calls", "tool_use", "function_call"})
_TOOL_FINISH_REASONS = frozenset({"tool_calls", "tool_use", "function_call"})
ToolExecutor = Callable[..., Any]

class _DeltaError(Exception): pass


_ALIASES = {"cg", "pcp", "sp", "u"}
_EXPORTS = {
    module_name: source for source, names in (
        ("recursion_core.child_env.egress_broker", "AuthProvider DEFAULT_POLICY EgressBroker EgressPolicy EgressRefused bearer_auth_provider"),
        (".._mcp_inject", "DirectLoopMcpBridge build_direct_loop_mcp_bridge resolve_direct_loop_mcp"),
        ("._loop_helpers", "CombinedCancel ToolCallAccumulator TurnUsageAccumulator accepts_cancel_event accumulate_tool_deltas "
                           "combine_cancel compact_history_records openai_messages openai_tools run_tool_cancellable tool_arguments tool_output"),
        (".local_uds", "DEFAULT_LIMITS LocalUdsClient StreamError StreamCancelled StreamHttpError StreamLimitExceeded "
                       "StreamLimits StreamProtocolError StreamTimeout ToolCallDelta resolve_local_profile"),
        ("copy", "deepcopy"),
        ("datetime", "datetime timezone"),
    ) for module_name in names.split()
}
_DEFAULT_LOCK = threading.Lock()


def _load_alias(name):
    if name == "cg": from recursion_core.routes import compaction_guard as mod
    elif name == "pcp": from recursion_core.routes import prompt_cache_plan as mod
    elif name == "sp": from recursion_core.routes import serving_profile as mod
    elif name == "u": from recursion_core.routes import usage as mod
    else: raise AttributeError(name)
    return mod


def __dir__():
    return sorted(set(globals()) | _ALIASES | _EXPORTS.keys() | {"DEFAULT_WATERMARKS"})


def __getattr__(name):
    if name == "DEFAULT_WATERMARKS":
        cg = _rt.cg
        with _DEFAULT_LOCK:
            if name not in globals():
                globals()[name] = cg.CompactionWatermarks(
                    low_water=4096, soft_water=16384, high_water=24576, hard_water=32768,
                    cooldown_turns=1, min_gain_tokens=64, max_attempts=3,
                )
            return globals()[name]
    if name in _ALIASES:
        value = _load_alias(name)
    elif name in _EXPORTS:
        from importlib import import_module
        value = getattr(import_module(_EXPORTS[name], __package__), name)
    else:
        raise AttributeError(name)
    return globals().setdefault(name, value)


_rt = sys.modules[__name__]


class DirectLoopConfig:
    """Immutable configuration for a direct streaming session or adapter."""
    def __init__(
        self, endpoint: str | None = None, local_engine: str | None = None,
        serving_profile: _rt.sp.Profile | str | None = None, system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        tools: tuple[Mapping[str, Any], ...] = (), rules: tuple[str, ...] = (), facts: Mapping[str, Any] | None = None,
        watermarks: _rt.cg.CompactionWatermarks = None, capacity_tokens: int | None = None,
        plan_settings: _rt.pcp.PlanSettings = None, egress_policy: _rt.EgressPolicy = None,
        stream_limits: _rt.StreamLimits = None, max_turns: int = 8,
        constraint_ledger: _rt.cg.ConstraintLedger | None = None, keep_recent_history: int = 2,
    ) -> None:
        if type(max_turns) is not int or not 1 <= max_turns <= _MAX_TURNS_CEILING: raise ValueError(f"max_turns must be between 1 and {_MAX_TURNS_CEILING}")
        if type(keep_recent_history) is not int or keep_recent_history < 0: raise ValueError("keep_recent_history must be a non-negative integer")
        if not isinstance(tools, (list, tuple, set, frozenset)): raise ValueError("invalid tools")
        if not isinstance(rules, (list, tuple, set, frozenset)): raise ValueError("invalid rules")
        tools, rules = tuple(tools), tuple(rules)
        if any(not isinstance(t, Mapping) or ("parameters" in t and not isinstance(t["parameters"], Mapping)) for t in tools): raise ValueError("invalid tools")
        if any(type(r) is not str for r in rules): raise ValueError("invalid rules")
        watermarks, plan_settings = _rt.DEFAULT_WATERMARKS if watermarks is None else watermarks, _rt.pcp.DEFAULT_SETTINGS if plan_settings is None else plan_settings
        egress_policy, stream_limits = _rt.DEFAULT_POLICY if egress_policy is None else egress_policy, _rt.DEFAULT_LIMITS if stream_limits is None else stream_limits
        values = locals()
        for name in self.__slots__:
            object.__setattr__(self, name, values[name])

    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)

    def __setattr__(self, name, value): raise AttributeError(f"cannot assign to field {name!r}")
    def __delattr__(self, name): raise AttributeError(f"cannot delete field {name!r}")
    def _values(self): return tuple(getattr(self, key) for key in self.__slots__)
    def __hash__(self): return hash(self._values())
    def __reduce__(self): return type(self), self._values()
    def __eq__(self, other):
        return self._values() == other._values() if type(self) is type(other) else NotImplemented
    def __repr__(self):
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__ if k != "endpoint")
        return f"DirectLoopConfig({fields})"


def _select_serving_profile(explicit: _rt.sp.Profile | str | None, local_engine: str | None, endpoint: str) -> _rt.sp.Profile:
    if isinstance(explicit, _rt.sp.Profile):
        return explicit
    if isinstance(explicit, str) and explicit:
        return _rt.sp.PROFILES[explicit] if explicit in _rt.sp.PROFILES else _rt.resolve_local_profile(explicit).serving_profile
    if local_engine is not None:
        return _rt.resolve_local_profile(local_engine).serving_profile
    if endpoint.lower().startswith(("unix:", "http://127.", "http://[::1]", "http://localhost")):
        return _rt.sp.PROFILES["vllm_apc_v1"]
    return _rt.sp.PROFILES["openai_responses_v1"]


_RFC3339_CACHE: tuple[int, str] = (-1, "")


def _rfc3339_utc(epoch_s: float) -> str:
    global _RFC3339_CACHE
    sec = math.floor(round(epoch_s, 6))
    cached_sec, cached_text = _RFC3339_CACHE
    if sec == cached_sec: return cached_text
    from datetime import datetime, timezone
    text = datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _RFC3339_CACHE = (sec, text)
    return text


def _prompt_tokens(settings: _rt.pcp.PlanSettings) -> Callable[[_rt.sp.Prompt], int]:
    return lambda prompt: _rt.pcp.estimated_tokens(sum(len(t) for t in prompt.tiers), settings)


_HEAD_CACHE_LOCK = threading.Lock()
_HEAD_CACHE: OrderedDict[tuple[Any, ...], tuple[Any, _rt.pcp.CompiledHead, tuple[dict[str, Any], ...], bytes]] = OrderedDict()
_HEAD_CACHE_MAX = 16


def _cached_head_and_tools(
    system_prompt: str, rules: tuple[str, ...], settings: _rt.pcp.PlanSettings, tools_ref: tuple[dict[str, Any], ...],
) -> tuple[_rt.pcp.CompiledHead, tuple[dict[str, Any], ...], bytes]:
    key = (system_prompt, rules, settings, id(tools_ref))
    with _HEAD_CACHE_LOCK:
        hit = _HEAD_CACHE.get(key)
        if hit is not None and _rt.pcp._unchanged(tools_ref, hit[0]):
            _HEAD_CACHE.move_to_end(key)
            return hit[1], hit[2], hit[3]
    # An MCP bridge can share its mutable definitions across sessions.
    tools_ref = _rt.deepcopy(tools_ref)
    blocks: list[tuple[str, Any]] = [("system", system_prompt)]
    blocks.extend(("tool", dict(tool)) for tool in tools_ref)
    blocks.extend(("policy", rule) for rule in rules)
    head = _rt.pcp.compile_head(blocks, settings=settings)
    oa_tools = tuple(_rt.openai_tools(tools_ref))
    tools_json = json.dumps(oa_tools, separators=(",", ":"), ensure_ascii=False).encode("utf-8") if oa_tools else b""
    with _HEAD_CACHE_LOCK:
        _HEAD_CACHE[key] = (tools_ref, head, oa_tools, tools_json)
        _HEAD_CACHE.move_to_end(key)
        while len(_HEAD_CACHE) > _HEAD_CACHE_MAX:
            _HEAD_CACHE.popitem(last=False)
    return head, oa_tools, tools_json


class DirectLoopSession:
    """Stateful direct streaming session wiring serving_profile, prompt_cache_plan, and compaction_guard."""

    def __init__(
        self, *, endpoint: str, model: str, config: DirectLoopConfig | None = None,
        client: _rt.LocalUdsClient | None = None, tool_executor: ToolExecutor | None = None,
        clock: Callable[[], float] = time.monotonic, wall_clock: Callable[[], float] = time.time,
        stream_id: str = "direct-main", mcp_api: Any = None, mcp_socket: str | None = None,
        mcp_environ: Mapping[str, str] | None = None, mcp_bridge: _rt.DirectLoopMcpBridge | None = None,
    ) -> None:
        cfg = config if config is not None else DirectLoopConfig(endpoint=endpoint)
        if not isinstance(endpoint, str) or not endpoint:
            raise ValueError("endpoint must be a non-empty string")
        if not isinstance(model, str) or not model or any(ch.isspace() for ch in model):
            raise ValueError("model must be a non-empty token")
        self._config, self._endpoint, self._model = cfg, endpoint, model
        self._profile = _select_serving_profile(cfg.serving_profile, cfg.local_engine, endpoint)
        self._plan_settings = _rt.pcp.check_settings(cfg.plan_settings)
        self._owns_broker = client is None
        self._broker = _rt.EgressBroker(cfg.egress_policy) if client is None else client.broker
        self._client = client if client is not None else _rt.LocalUdsClient(
            broker=self._broker, limits=cfg.stream_limits, clock=clock,
        )
        self._tools = tuple(_rt.deepcopy(dict(tool)) for tool in cfg.tools) if cfg.tools else ()
        self._openai_tools_cache: list[dict[str, Any]] | None = None
        self._openai_tools_json: bytes | None = None
        self._tool_blocks_cache: tuple[tuple[str, dict[str, Any]], ...] | None = None
        self._tool_executor, self._clock, self._wall = tool_executor, clock, wall_clock
        self._mcp_bridge: _rt.DirectLoopMcpBridge | None = None
        self._ledger = _rt.pcp.CacheLedger(self._profile, self._plan_settings)
        self._compactor = _rt.cg.CompactionController(self._profile, cfg.watermarks, capacity_tokens=cfg.capacity_tokens)
        self._display = _rt.cg.DisplaySyncState(stream_id)
        self._history: list[dict[str, Any]] = []
        self._history_cache = _rt.pcp.HistoryCache()
        self._last_prompt: _rt.sp.Prompt | None = None
        self._last_turn_at: float | None = None
        self._turn_counter = self._display_rev = 0
        self._lock = threading.RLock()
        if mcp_bridge is not None or mcp_api is not None or mcp_socket is not None:
            bridge = mcp_bridge if mcp_bridge is not None else _rt.build_direct_loop_mcp_bridge(
                api=mcp_api, socket_path=mcp_socket, fallback_executor=tool_executor, environ=mcp_environ,
            )
            self._attach_mcp_bridge(bridge)

    def _attach_mcp_bridge(self, bridge: _rt.DirectLoopMcpBridge) -> None:
        self._mcp_bridge = bridge
        if not self._tools and self._tool_executor is None:
            self._tools = bridge.tools if self._config.facts is None else _rt.deepcopy(bridge.tools)
            self._tool_executor = bridge.tool_executor
            self._openai_tools_cache = self._openai_tools_json = self._tool_blocks_cache = None
            return
        self.register_tool_provider(bridge.tools, bridge.tool_executor)

    def register_tool_provider(self, tools: Sequence[Mapping[str, Any]], executor: ToolExecutor) -> tuple[str, ...]:
        """Register additional tool definitions and chain ``executor`` for those tool names."""
        with self._lock:
            merged: dict[str, dict[str, Any]] = {str(t.get("name", "")): dict(t) for t in self._tools if t.get("name")}
            provider_names: set[str] = set()
            for item in tools:
                entry = dict(item)
                name = str(entry.get("name", ""))
                if not name:
                    continue
                provider_names.add(name)
                merged[name] = entry
            if provider_names:
                self._tools = _rt.deepcopy(tuple(merged.values()))
                self._openai_tools_cache = self._openai_tools_json = self._tool_blocks_cache = None
            prev = self._tool_executor
            owned = frozenset(provider_names)
            exec_cancel = _rt.accepts_cancel_event(executor)
            prev_cancel = _rt.accepts_cancel_event(prev) if prev is not None else False

            def chained(name: str, args: Mapping[str, Any], *, cancel_event: Any = None) -> Any:
                if name in owned:
                    return executor(name, args, cancel_event=cancel_event) if exec_cancel else executor(name, args)
                if prev is not None:
                    return prev(name, args, cancel_event=cancel_event) if prev_cancel else prev(name, args)
                return {"error": f"unknown_tool:{name}"}

            self._tool_executor = chained
            return tuple(sorted(owned))

    @property
    def tools(self) -> tuple[dict[str, Any], ...]:
        with self._lock: return _rt.deepcopy(self._tools)
    @property
    def mcp_bridge(self) -> _rt.DirectLoopMcpBridge | None: return self._mcp_bridge
    @property
    def profile(self) -> _rt.sp.Profile: return self._profile
    @property
    def cache_ledger(self) -> _rt.pcp.CacheLedger: return self._ledger
    @property
    def compaction_controller(self) -> _rt.cg.CompactionController: return self._compactor
    @property
    def display_sync(self) -> _rt.cg.DisplaySyncState: return self._display
    @property
    def history(self) -> tuple[dict[str, Any], ...]:
        with self._lock: return _rt.deepcopy(tuple(self._history))

    def close(self) -> None:
        if self._owns_broker:
            close_fn = getattr(self._broker, "close", None)
            if callable(close_fn): close_fn()
    def __enter__(self) -> DirectLoopSession: return self
    def __exit__(self, *exc: object) -> None: self.close()

    def _pinned_rules(self) -> tuple[str, ...]:
        ledger = self._config.constraint_ledger
        return (*ledger.render_pinned_block(), *self._config.rules) if ledger is not None else self._config.rules

    def _tool_blocks(self) -> tuple[tuple[str, dict[str, Any]], ...]:
        if self._tool_blocks_cache is None:
            self._tool_blocks_cache = tuple(("tool", dict(tool)) for tool in self._tools)
        return self._tool_blocks_cache

    def _cached_openai_tools(self) -> list[dict[str, Any]]:
        if self._openai_tools_cache is None:
            self._openai_tools_cache = _rt.openai_tools(self._tools)
        return _rt.deepcopy(self._openai_tools_cache)

    def _build_blocks(self, history: Sequence[Mapping[str, Any]], turn_prompt: str,
                      *, turn_index: int, now_rfc3339: str) -> list[tuple[str, Any]]:
        blocks: list[tuple[str, Any]] = [("system", self._config.system_prompt)]
        blocks.extend(self._tool_blocks())
        blocks.extend(("policy", rule) for rule in self._pinned_rules())
        blocks.extend(("fact", (k, v)) for k, v in sorted((self._config.facts or {}).items()))
        blocks.extend(("history", dict(entry)) for entry in history)
        blocks.extend((("clock", now_rfc3339), ("counter", ("turn", turn_index)), ("turn", turn_prompt)))
        return blocks

    def _fast_compiled_head(self, rules: tuple[str, ...]) -> _rt.pcp.CompiledHead | None:
        sys_prompt = self._config.system_prompt
        if self._config.facts is not None or type(sys_prompt) is not str or any(type(r) is not str for r in rules):
            return None
        if self._tools and (self._mcp_bridge is None or self._tools is not self._mcp_bridge.tools):
            return None
        head, _, tools_json = _cached_head_and_tools(sys_prompt, rules, self._plan_settings, self._tools)
        self._openai_tools_json = tools_json or None
        return head

    def _plan_and_guard(self, turn_prompt: str, outbound_headers: Mapping[str, str], events: list[dict],
                        *, inter_turn_gap_s: int | None = None) -> tuple[_rt.pcp.RequestPlan, list[dict[str, Any]]]:
        now_wall, now_mono = self._wall(), self._clock()
        gap_s = (0 if self._last_turn_at is None else max(0, int(now_mono - self._last_turn_at))) \
            if inter_turn_gap_s is None else max(0, int(inter_turn_gap_s))
        self._turn_counter += 1
        stamp = _rfc3339_utc(now_wall)
        rules = self._pinned_rules()
        head = self._fast_compiled_head(rules)
        if head is None: self._history_cache.reset()
        tail_blocks = (("clock", stamp), ("counter", ("turn", self._turn_counter)), ("turn", turn_prompt))

        def _make_plan(hist: Sequence[Mapping[str, Any]]) -> _rt.pcp.RequestPlan:
            if head is not None:
                return _rt.pcp.plan_request_with_head(
                    self._profile, head, hist, tail_blocks, headers=outbound_headers, history_cache=self._history_cache,
                )
            blocks = self._build_blocks(hist, turn_prompt, turn_index=self._turn_counter, now_rfc3339=stamp)
            return _rt.pcp.plan_request(self._profile, blocks, headers=outbound_headers, settings=self._plan_settings)

        plan = _make_plan(self._history)
        previous = self._last_prompt if self._last_prompt is not None else plan.prompt
        required_rules = (self._config.constraint_ledger.render_pinned_block()
                          if self._config.constraint_ledger is not None else None)
        token_counter = _prompt_tokens(self._plan_settings)
        compacted_history: list[dict[str, Any]] | None = None

        def do_compact(cand: _rt.sp.Prompt) -> _rt.sp.Prompt:
            nonlocal compacted_history
            before, wm = token_counter(cand), self._config.watermarks
            best_hist: list[dict[str, Any]] | None = None
            best_prompt: _rt.sp.Prompt | None = None
            for keep in range(self._config.keep_recent_history, -1, -1):
                trial_hist = _rt.compact_history_records(self._history, keep_recent=keep)
                trial_prompt = (
                    _rt.pcp.partition_with_head(head, trial_hist, tail_blocks, settings=self._plan_settings)
                    if head is not None else _rt.pcp.partition(
                        self._build_blocks(trial_hist, turn_prompt, turn_index=self._turn_counter, now_rfc3339=stamp),
                        settings=self._plan_settings,
                    )
                )
                after = token_counter(trial_prompt)
                best_hist, best_prompt = trial_hist, trial_prompt
                if after < before and (before - after) >= wm.min_gain_tokens and after < wm.hard_water:
                    break
            compacted_history = best_hist
            return best_prompt if best_prompt is not None else cand

        transition = self._compactor.advance(
            previous, plan.prompt, inter_turn_gap_s=gap_s, token_counter=token_counter,
            compact_fn=do_compact, required_pinned_rules=required_rules,
        )
        if transition.compacted and compacted_history is not None:
            self._history = compacted_history
            plan = _make_plan(self._history)
            self._display_rev += 1
            self._display.commit_turn(self._display_rev, transition.before_tokens)
            self._display_rev += 1
            self._display.commit_compaction(self._display_rev, transition.after_tokens)
            events.append(c.event("compaction", f"{ENGINE}.compaction_guard", {
                "action": transition.decision.action.value, "before_tokens": transition.before_tokens,
                "after_tokens": transition.after_tokens, "revision": transition.revision,
            }))
        else:
            self._display_rev += 1
            self._display.commit_turn(self._display_rev, transition.after_tokens)
        reused_bytes = (self._ledger.observe_with_head(plan, head, history_cache=self._history_cache)
                        if head is not None else self._ledger.observe(plan))
        self._last_prompt, self._last_turn_at = plan.prompt, now_mono
        events.append(c.event("cache_plan", f"{ENGINE}.prompt_cache_plan", {
            "profile_id": plan.profile_id, "head_sha256": plan.head_sha256[:16],
            "request_bytes": plan.request_bytes, "reused_bytes": reused_bytes,
            "live_tokens": self._display.live_tokens, "marks": len(plan.marks),
        }))
        return plan, list(self._history)

    def _run_tools(
        self, calls: Sequence[Mapping[str, Any]], cancel_event: Any, deadline_at: float, events: list[dict], *,
        on_worker: Callable[[threading.Thread], None] | None = None,
        on_worker_done: Callable[[threading.Thread], None] | None = None,
    ) -> list[dict[str, Any]]:
        raw_results: list[tuple[int, dict[str, Any]]] = []
        pending_events: list[dict] = []
        for idx, call in enumerate(calls):
            if cancel_event is not None and cancel_event.is_set():
                raise _rt.StreamCancelled("cancelled before tool call")
            if self._clock() >= deadline_at:
                raise _rt.StreamTimeout("deadline exceeded before tool call")
            name, call_id = str(call.get("name", "")), str(call.get("id", f"call_{idx}"))
            parsed = _rt.tool_arguments(str(call.get("arguments", "{}")))
            if parsed is None:
                output: Any = {"error": "invalid_tool_arguments"}
            elif self._tool_executor is None:
                output = {"error": "tool_executor_unavailable"}
            else:
                output = _rt.run_tool_cancellable(
                    self._tool_executor, name, parsed,
                    cancel_event=cancel_event, deadline_at=deadline_at,
                    clock=self._clock, on_worker=on_worker, on_worker_done=on_worker_done,
                )
            if cancel_event is not None and cancel_event.is_set():
                raise _rt.StreamCancelled("cancelled after tool call")
            text_out = _rt.tool_output(output)
            pending_events.append(c.event("tool_call", f"{ENGINE}.tool", {"name": name, "call_id": call_id}))
            raw_results.append((idx, {"role": "tool", "tool_call_id": call_id, "name": name, "content": text_out}))
        events.extend(pending_events)
        return _rt.sp.ordered_results(raw_results)

    def run_turn(
        self, prompt: str, *, request_id: str = "direct-1", connection_id: str = "local:default",
        deadline_at: float | None = None, cancel_event: Any = None, auth_provider: _rt.AuthProvider | None = None,
        headers: Mapping[str, str] = (), proxy_env: Mapping[str, str] | None = None,
        on_delta: Callable[[str], None] | None = None, inter_turn_gap_s: int | None = None,
        on_worker: Callable[[threading.Thread], None] | None = None,
        on_worker_done: Callable[[threading.Thread], None] | None = None,
    ) -> dict:
        """Execute one direct streaming turn (including bounded multi-turn tool calls)."""
        with self._lock:
            eff_deadline = deadline_at if deadline_at is not None else self._clock() + 60.0
            events: list[dict] = []
            text_parts: list[str] = []
            usage_acc = _rt.TurnUsageAccumulator(ENGINE, connection_id, self._model, self._profile)
            turn_input = prompt

            def _finish(code: str | None, *, detail: str = "", include_text: bool = True,
                        unread_if_empty: bool = False) -> dict:
                usage_acc.emit_turn(events, unread_if_empty=unread_if_empty)
                return c.result(request_id, code, text="".join(text_parts) if include_text else "",
                                events=events, detail=detail)

            outbound_headers = {"accept": "text/event-stream", "content-type": "application/json",
                                "user-agent": f"{self._plan_settings.client_name}/1.0"}
            outbound_headers.update(headers)
            for round_idx in range(self._config.max_turns):
                if cancel_event is not None and cancel_event.is_set():
                    return _finish(c.ENGINE_EXITED, detail="cancelled")
                if self._clock() >= eff_deadline:
                    return _finish(c.DEADLINE_EXCEEDED, detail="recursion deadline")
                try:
                    plan, snap_hist = self._plan_and_guard(
                        turn_input, outbound_headers, events,
                        inter_turn_gap_s=inter_turn_gap_s if round_idx == 0 else 0,
                    )
                except (_rt.pcp.HeaderRefused, _rt.pcp.HeadJitter, _rt.sp.PrefixJitter) as exc:
                    return _finish(c.LAUNCH_REFUSED, include_text=False, detail=str(exc))
                except _rt.cg.CompactionRefused as exc:
                    detail = "context_full" if "context full" in str(exc) else "compaction_refused"
                    return _finish(c.ENGINE_ERROR, detail=detail)
                messages = _rt.openai_messages(self._config.system_prompt, self._pinned_rules(),
                                           self._config.facts or {}, snap_hist, turn_input)
                payload: dict[str, Any] = {"model": self._model, "messages": messages, "stream": True}
                if self._tools: payload["tools"] = self._openai_tools_json or self._cached_openai_tools()
                round_text: list[str] = []
                tool_deltas = _rt.ToolCallAccumulator()
                round_finish_reason: str | None = None
                round_usage: dict[str, int] = {}
                try:
                    try:
                        stream = self._client.stream_chat_completion(
                            self._endpoint, payload, headers=plan.headers, auth_provider=auth_provider,
                            cancel_event=cancel_event, deadline_at=eff_deadline, proxy_env=proxy_env,
                            local_engine=self._config.local_engine,
                        )
                        with contextlib.closing(stream):
                            for chunk in stream:
                                if cancel_event is not None and cancel_event.is_set():
                                    raise _rt.StreamCancelled()
                                if chunk.kind == "text_delta" and chunk.text:
                                    round_text.append(chunk.text)
                                    if on_delta is not None:
                                        try:
                                            on_delta(chunk.text)
                                        except (_rt.EgressRefused, _rt.StreamError, OSError):
                                            raise
                                        except Exception as exc:
                                            raise _DeltaError from exc
                                    if cancel_event is not None and cancel_event.is_set():
                                        raise _rt.StreamCancelled()
                                elif chunk.kind == "tool_call_delta" and chunk.tool_call is not None:
                                    tool_deltas.add(chunk.tool_call)
                                elif chunk.kind == "usage" and chunk.usage is not None:
                                    for key in _rt.u.COUNTS:
                                        val = _rt.u.whole(chunk.usage.get(key))
                                        if val is not None:
                                            round_usage[key] = val
                                elif chunk.kind == "done":
                                    round_finish_reason = chunk.finish_reason
                    finally:
                        assistant_text = "".join(round_text)
                        del round_text
                        if assistant_text: text_parts.append(assistant_text)
                        usage_acc.record_round(round_usage)
                except _rt.EgressRefused as exc:
                    return _finish(c.LAUNCH_REFUSED, include_text=False, detail=exc.cause)
                except _rt.StreamCancelled:
                    return _finish(c.ENGINE_EXITED, detail="cancelled")
                except _rt.StreamTimeout:
                    if cancel_event is not None and cancel_event.is_set():
                        return _finish(c.ENGINE_EXITED, detail="cancelled")
                    return _finish(c.DEADLINE_EXCEEDED, detail="recursion deadline")
                except _rt.StreamLimitExceeded:
                    return _finish(c.ENGINE_ERROR, detail="output_limit")
                except _rt.StreamProtocolError as exc:
                    return _finish(c.PROTOCOL_ERROR, detail=str(exc))
                except _rt.StreamHttpError as exc:
                    usage_acc.emit_turn(events)
                    return self._http_error_result(request_id, exc, text_parts, events)
                except (OSError, _DeltaError) as exc:
                    if cancel_event is not None and cancel_event.is_set():
                        return _finish(c.ENGINE_EXITED, detail="cancelled")
                    detail = "delta callback failed" if isinstance(exc, _DeltaError) else f"engine io: {type(exc).__name__}"
                    return _finish(c.ENGINE_ERROR, detail=detail)
                if cancel_event is not None and cancel_event.is_set():
                    return _finish(c.ENGINE_EXITED, detail="cancelled")
                calls = tool_deltas.calls()
                norm_reason = (round_finish_reason or "").strip().lower()
                if norm_reason not in _SUCCESS_FINISH_REASONS or (norm_reason in _TOOL_FINISH_REASONS and not calls):
                    safe_reason = "".join(
                        ch for ch in (round_finish_reason or "").strip() if 32 < ord(ch) < 127
                    )[:64] or "missing_tool_calls"
                    return _finish(c.ENGINE_ERROR, detail=f"incomplete stream: finish_reason={safe_reason}")
                if calls:
                    usage_acc.emit_call(events)
                    wire_calls = [
                        {"id": item["id"], "type": "function",
                         "function": {"name": item["name"], "arguments": item["arguments"]}}
                        for item in calls
                    ]
                    try:
                        tool_msgs = self._run_tools(
                            calls, cancel_event, eff_deadline, events,
                            on_worker=on_worker, on_worker_done=on_worker_done,
                        )
                    except _rt.StreamCancelled:
                        return _finish(c.ENGINE_EXITED, detail="cancelled")
                    except _rt.StreamTimeout:
                        return _finish(c.DEADLINE_EXCEEDED, detail="recursion deadline")
                    if cancel_event is not None and cancel_event.is_set():
                        return _finish(c.ENGINE_EXITED, detail="cancelled")
                    if turn_input:
                        self._history.append({"role": "user", "content": turn_input})
                    self._history.append({"role": "assistant", "content": assistant_text, "tool_calls": wire_calls})
                    self._history.extend(tool_msgs)
                    turn_input = ""
                    continue
                if turn_input:
                    self._history.append({"role": "user", "content": turn_input})
                self._history.append({"role": "assistant", "content": assistant_text})
                return _finish(None, unread_if_empty=True)
            return _finish(c.ENGINE_ERROR, detail="max_turns_exceeded")

    def _http_error_result(self, request_id: str, exc: _rt.StreamHttpError,
                           text_parts: list[str], events: list[dict]) -> dict:
        if exc.status_code == 429 or exc.error_type in ("rate_limit", "rate_limit_exceeded"):
            reset_at = self._clock() + exc.retry_after_s if exc.retry_after_s is not None else None
            limit = c.limit_signal("connection", f"{ENGINE}.http_429", reset_at=reset_at)
            return c.result(request_id, c.PLAN_LIMIT, text="".join(text_parts),
                            limit=limit, events=events, detail="rate_limit")
        if exc.status_code in (401, 403):
            return c.result(request_id, c.AUTH_FAILED, text="".join(text_parts),
                            events=events, detail=f"http_{exc.status_code}")
        if c.sounds_like_quota(exc.message):
            return c.result(request_id, c.SHORT_FAULT, text="".join(text_parts),
                            events=events, detail=f"untyped quota-like text on {self._model}")
        return c.result(request_id, c.ENGINE_ERROR, text="".join(text_parts),
                        events=events, detail=f"http_{exc.status_code}")


def run_direct_turn(
    endpoint: str, model: str, prompt: str, *, config: DirectLoopConfig | None = None,
    auth_provider: _rt.AuthProvider | None = None, tool_executor: ToolExecutor | None = None,
    cancel_event: Any = None, deadline_s: float = 60.0, clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time, on_delta: Callable[[str], None] | None = None,
) -> dict:
    """One-shot direct streaming turn helper backed by ``DirectLoopSession``."""
    with DirectLoopSession(endpoint=endpoint, model=model, config=config, tool_executor=tool_executor,
                           clock=clock, wall_clock=wall_clock) as session:
        return session.run_turn(prompt, deadline_at=clock() + deadline_s, cancel_event=cancel_event,
                                auth_provider=auth_provider, on_delta=on_delta)


def _close_broker_safe(broker: _rt.EgressBroker) -> None:
    close_fn = getattr(broker, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


class RecursionLoopAdapter(RouteAdapter):
    """``RouteAdapter`` implementation for the native in-process ``recursion_loop`` engine."""

    engine = ENGINE

    def __init__(
        self, launcher, clock: Callable[[], float], credentials: Credentials, parent_env: Mapping[str, str], *,
        endpoint: str | None = None, local_engine: str | None = None, serving_profile: _rt.sp.Profile | str | None = None,
        egress_policy: _rt.EgressPolicy = None, plan_settings: _rt.pcp.PlanSettings = None,
        watermarks: _rt.cg.CompactionWatermarks = None, stream_limits: _rt.StreamLimits = None,
        tool_executor: ToolExecutor | None = None, tools: Sequence[Mapping[str, Any]] = (),
        system_prompt: str = DEFAULT_SYSTEM_PROMPT, rules: Sequence[str] = (), facts: Mapping[str, Any] | None = None,
        max_turns: int = 8, binary: str | None = None, wall_clock: Callable[[], float] | None = None,
        mcp_api: Any = None, mcp_socket: str | None = None,
    ) -> None:
        super().__init__(launcher, clock, credentials, parent_env, wall_clock=wall_clock)
        self._endpoint, self._local_engine, self._serving_profile = endpoint, local_engine, serving_profile
        self._egress_policy, self._plan_settings = egress_policy, plan_settings
        self._watermarks, self._stream_limits = watermarks, stream_limits
        self._tool_executor, self._tools = tool_executor, tuple(dict(t) for t in tools)
        self._system_prompt, self._rules = system_prompt, tuple(rules)
        self._facts = dict(facts) if facts is not None else None
        self._max_turns, self._binary = max_turns, binary
        self._mcp_api, self._mcp_socket = mcp_api, mcp_socket
        self._client_lock = threading.Lock()
        self._shared_broker: _rt.EgressBroker | None = None
        self._shared_client: _rt.LocalUdsClient | None = None
        self._closed = False

    def _get_shared_client(self) -> _rt.LocalUdsClient | None:
        client = self._shared_client
        if client is not None and not self._closed:
            return client
        with self._client_lock:
            if self._closed:
                return None
            if self._shared_client is None:
                policy = self._egress_policy if self._egress_policy is not None else _rt.DEFAULT_POLICY
                limits = self._stream_limits if self._stream_limits is not None else _rt.DEFAULT_LIMITS
                broker = _rt.EgressBroker(policy)
                self._shared_broker = broker
                self._shared_client = _rt.LocalUdsClient(broker=broker, limits=limits, clock=self._clock)
                weakref.finalize(self, _close_broker_safe, broker)
            return self._shared_client

    def close(self) -> None:
        with self._client_lock:
            self._closed = True
            broker, self._shared_broker = self._shared_broker, None
            self._shared_client = None
        if broker is not None:
            _close_broker_safe(broker)
        close_ln = getattr(self._launcher, "close", None)
        if callable(close_ln):
            close_ln()

    def _auth_provider_for(self, request: Mapping[str, Any]) -> _rt.AuthProvider | None:
        conn = request["route"]["connection"]
        if conn["kind"] != "api_key":
            return None
        from recursion_core.child_env.egress_broker import EgressRefused, bearer_auth_provider
        env_name = conn.get("credential_env", "")
        if env_name not in _ALLOWED_API_KEY_ENVS:
            raise c.RouteError(c.LAUNCH_REFUSED, f"credential_env {env_name} not allowed for {self.engine}")
        conn_id = conn["id"]

        def fetch() -> str:
            try:
                value = self._credentials(conn_id, env_name)
            except KeyError:
                value = ""
            if not isinstance(value, str) or not value:
                raise EgressRefused("credential_missing", conn_id)
            return value

        return bearer_auth_provider(fetch)

    def prepare_run(self, request: dict, deadline_at: float):
        """Validate and launch the in-process handle synchronously; return ``(early_res, exec_fn, abort_fn)``."""
        rid, route = request["request_id"], request["route"]
        model = route["model"]
        if not isinstance(model, str) or not model or model.startswith("-") or any(ch.isspace() for ch in model):
            return c.result(rid, c.LAUNCH_REFUSED, detail="model"), None, None
        endpoint = route.get("endpoint") or route.get("base_url") or self._endpoint
        if not isinstance(endpoint, str) or not endpoint or (route["connection"]["kind"] == "api_key" and self._endpoint and endpoint != self._endpoint):
            return c.result(rid, c.LAUNCH_REFUSED, detail="endpoint_not_bound" if isinstance(endpoint, str) and endpoint else "endpoint_missing"), None, None
        try:
            auth_provider = self._auth_provider_for(request)
            for_run = getattr(self._mcp_api, "for_run", None)
            default_api = for_run(rid) if callable(for_run) else self._mcp_api
            from recursion_core.routes._mcp_options import prepare_direct_loop_mcp
            mcp_bridge, defer_mcp = prepare_direct_loop_mcp(
                request, self._parent_env, default_api, self._mcp_socket, self._tool_executor)
        except c.RouteError as exc:
            return c.result(rid, exc.code, detail=exc.detail), None, None
        handle = None
        if getattr(self._launcher, "is_in_process", False):
            try: handle = self._launcher([ENGINE, "--model", model], env={}, shell=False, run_id=rid)
            except c.RouteError as exc: return c.result(rid, exc.code, detail=exc.detail), None, None
            except OSError as exc: return c.result(rid, c.ENGINE_ERROR, detail=f"launch failed: {type(exc).__name__}"), None, None

        def _release_handle() -> None:
            if handle is not None:
                release = getattr(self._launcher, "release", None)
                if callable(release): release(getattr(handle, "run_id", rid))
                else: handle.close()

        def _abort_handle() -> None:
            if handle is not None:
                handle.fence("start_abandoned")
                writer = getattr(handle, "_output_writer", None)
                if writer is not None:
                    handle._output_writer = None
                    writer.discard_unused()
            _release_handle()

        def _execute() -> dict:
            entered, session, mark_done = False, None, None
            try:
                mark_done = getattr(handle, "mark_completed", None)
                bridge = defer_mcp() if defer_mcp else mcp_bridge
                cancel_event = _rt.combine_cancel(request.get("cancel_event"), getattr(handle, "cancel_event", None))
                try:
                    cfg = DirectLoopConfig(
                        endpoint=endpoint, local_engine=route.get("local_engine") or self._local_engine,
                        serving_profile=route.get("serving_profile") or self._serving_profile,
                        system_prompt=str(route.get("system_prompt") or self._system_prompt), tools=route.get("tools", self._tools), rules=route.get("rules", self._rules),
                        facts=route.get("facts") if isinstance(route.get("facts"), Mapping) else self._facts,
                        watermarks=self._watermarks, plan_settings=self._plan_settings, egress_policy=self._egress_policy, stream_limits=self._stream_limits, max_turns=route.get("max_turns", self._max_turns),
                    )
                except TypeError as exc: raise ValueError(str(exc)) from None
                session = DirectLoopSession(
                    endpoint=endpoint, model=model, config=cfg, client=self._get_shared_client(),
                    tool_executor=self._tool_executor, clock=self._clock, wall_clock=self._wall,
                    stream_id=rid, mcp_bridge=bridge,
                )
                headers = route.get("headers") if isinstance(route.get("headers"), Mapping) else {}
                caller_delta = request.get("on_delta") if callable(request.get("on_delta")) else None
                handle_delta = getattr(handle, "publish_delta", None)
                if callable(caller_delta) and callable(handle_delta):
                    def on_delta(chunk: str) -> None: handle_delta(chunk); caller_delta(chunk)
                else:
                    on_delta = handle_delta if callable(handle_delta) else caller_delta
                enter_loop = getattr(handle, "enter_loop", None)
                if callable(enter_loop): enter_loop(); entered = True
                res = session.run_turn(
                    request["prompt"], request_id=rid, connection_id=c.connection_key(route),
                    deadline_at=deadline_at, cancel_event=cancel_event, auth_provider=auth_provider,
                    headers=headers, proxy_env=self._parent_env, on_delta=on_delta,
                    on_worker=getattr(handle, "track_worker", None),
                    on_worker_done=getattr(handle, "worker_done", None),
                )
                if callable(mark_done):
                    mark_done(0 if res["code"] is None else (-15 if res["code"] == c.ENGINE_EXITED and res.get("detail") == "cancelled" else 1))
                return res
            except c.RouteError as exc:
                if callable(mark_done): mark_done(1)
                return c.result(rid, exc.code, detail=exc.detail)
            except ValueError as exc:
                if callable(mark_done): mark_done(1)
                return c.result(rid, c.LAUNCH_REFUSED, detail=str(exc))
            finally:
                if session is not None: session.close()
                if handle is not None and entered and callable(getattr(handle, "exit_loop", None)): handle.exit_loop()
                _release_handle()

        return None, _execute, _abort_handle

    def run(self, request: dict, deadline_at: float) -> dict:
        early, exec_fn, _abort = self.prepare_run(request, deadline_at)
        return early if early is not None or exec_fn is None else exec_fn()


def recursion_loop_factory(launcher, clock: Callable[[], float], credentials: Credentials,
                           environ: Mapping[str, str], **options) -> RecursionLoopAdapter:
    """EngineTable factory for the native ``recursion_loop`` direct streaming adapter."""
    return RecursionLoopAdapter(launcher, clock, credentials, environ, **options)
