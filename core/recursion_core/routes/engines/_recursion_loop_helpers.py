"""Prompt planning and compaction under the direct session's turn lock."""


def _configured_head(pcp, session, stable, headers):
    """Cache one validated snapshot per session, separate from the mutable wire tools."""
    settings = session._plan_settings
    cached = session._configured_head
    if cached is not None and cached[1].settings is settings and pcp._unchanged(stable, cached[0]):
        return cached[1]
    pcp.check_headers(headers, settings)
    try:
        saved = pcp._snapshot(stable)
        head = pcp.compile_head(saved, settings=settings)
    except (TypeError, ValueError):
        # The full planner determines precedence among malformed head, history and tail blocks.
        return None
    session._configured_head = saved, head
    return head


def plan_and_guard(rt, session, turn_prompt, outbound_headers, events, inter_turn_gap_s):
    now_wall, now_mono = session._wall(), session._clock()
    if inter_turn_gap_s is None:
        inter_turn_gap_s = 0 if session._last_turn_at is None else now_mono - session._last_turn_at
    gap_s = max(0, int(inter_turn_gap_s))
    session._turn_counter += 1
    stamp = rt._rfc3339_utc(now_wall)
    head = session._fast_compiled_head(session._pinned_rules())
    tail = (("clock", stamp), ("counter", ("turn", session._turn_counter)), ("turn", turn_prompt))
    cfg, settings = session._config, session._plan_settings

    def blocks(history):
        return session._build_blocks(history, turn_prompt, turn_index=session._turn_counter, now_rfc3339=stamp)

    if head is None and session._tools and cfg.constraint_ledger is None and type(outbound_headers) is dict:
        items = blocks(())
        if len(items) + len(session._history) <= settings.max_blocks:
            head = _configured_head(rt.pcp, session, tuple(items[:-len(tail)]), outbound_headers)
    if head is None:
        session._history_cache.reset()

    def make_plan(history):
        if head is not None:
            return rt.pcp.plan_request_with_head(
                session._profile, head, history, tail, headers=outbound_headers, history_cache=session._history_cache,
            )
        return rt.pcp.plan_request(session._profile, blocks(history), headers=outbound_headers, settings=settings)

    plan = make_plan(session._history)
    previous = session._last_prompt if session._last_prompt is not None else plan.prompt
    required_rules = cfg.constraint_ledger.render_pinned_block() if cfg.constraint_ledger is not None else None
    token_counter = rt._prompt_tokens(settings)
    compacted_history = None

    def do_compact(cand):
        nonlocal compacted_history
        before, wm = token_counter(cand), cfg.watermarks
        trial = cand
        for keep in range(cfg.keep_recent_history, -1, -1):
            compacted_history = rt.compact_history_records(session._history, keep_recent=keep)
            trial = (rt.pcp.partition_with_head(head, compacted_history, tail, settings=settings)
                     if head is not None else rt.pcp.partition(blocks(compacted_history), settings=settings))
            after = token_counter(trial)
            if after < before and before - after >= wm.min_gain_tokens and after < wm.hard_water:
                break
        return trial

    transition = session._compactor.advance(
        previous, plan.prompt, inter_turn_gap_s=gap_s, token_counter=token_counter,
        compact_fn=do_compact, required_pinned_rules=required_rules,
    )
    if transition.compacted and compacted_history is not None:
        session._history = compacted_history
        plan = make_plan(session._history)
        session._display_rev += 1
        session._display.commit_turn(session._display_rev, transition.before_tokens)
        session._display_rev += 1
        session._display.commit_compaction(session._display_rev, transition.after_tokens)
        events.append(rt.c.event("compaction", f"{rt.ENGINE}.compaction_guard", {
            "action": transition.decision.action.value, "before_tokens": transition.before_tokens,
            "after_tokens": transition.after_tokens, "revision": transition.revision,
        }))
    else:
        session._display_rev += 1
        session._display.commit_turn(session._display_rev, transition.after_tokens)
    reused_bytes = (session._ledger.observe_with_head(plan, head, history_cache=session._history_cache)
                    if head is not None else session._ledger.observe(plan))
    session._last_prompt, session._last_turn_at = plan.prompt, now_mono
    events.append(rt.c.event("cache_plan", f"{rt.ENGINE}.prompt_cache_plan", {
        "profile_id": plan.profile_id, "head_sha256": plan.head_sha256[:16],
        "request_bytes": plan.request_bytes, "reused_bytes": reused_bytes,
        "live_tokens": session._display.live_tokens, "marks": len(plan.marks),
    }))
    return plan, list(session._history), reused_bytes, gap_s


def configured_local_engine(cfg):
    if cfg.local_engine is not None or cfg.local_serving_config is None:
        return cfg.local_engine
    from collections.abc import Mapping

    config = cfg.local_serving_config
    runtime = config.get("runtime") if isinstance(config, Mapping) else getattr(config, "runtime", None)
    if runtime in ("sglang", "vllm", "vllm-metal"):
        return "sglang" if runtime == "sglang" else "vllm"
    return None  # Let the serving guard name the refusal.


def local_preflight(rt, session, events):
    from recursion_core.subscription_routes.orchestration import evaluate_lane_posture

    cfg = session._config
    route = {"engine": rt.ENGINE, "lane": "local", "tools": session._tools,
             "serving_profile": session.profile.profile_id}
    route["endpoint"] = session._endpoint
    if cfg.local_engine is not None:
        route["local_engine"] = cfg.local_engine
    decision = evaluate_lane_posture(route, local_serving=cfg.local_serving_config)
    if not decision.ok:
        return decision.code
    if decision.strategy:
        events.append(rt.c.event("two_pass", f"{rt.ENGINE}.local_serving_guard", {"strategy": decision.strategy}))
    return None


def emit_turn(rt, session, usage_acc, estimate, events, unread_if_empty=False):
    before = len(events)
    usage_acc.emit_turn(events, unread_if_empty=unread_if_empty)
    if not estimate.request_bytes:
        return
    turn = events[-1]["data"]["spans"]["turn"] if len(events) > before else {}
    report = session.cache_calibration.reconcile(estimate, turn)
    source = f"{rt.ENGINE}.cache_calibration"
    if session._config.cache_calibrator is not None:
        events.append(rt.c.event("cache_calibration", source, report))
    if report["cache_collapse"]:
        events.append(rt.c.event("cache_collapse", source, dict(report, reason=report["collapse_reason"])))
