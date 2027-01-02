"""Read-only routing explanations. Registration also runs in the CLI."""


def register(hooks):
    service = RoutingExplainService()
    hooks.service(service)
    hooks.methods.register("route.explain", service.handle)


class RoutingExplainService:
    """Use the caller's authorized inventory reads and the operator's routing file."""

    name = "routing"
    ready = False

    def start(self, context):
        self.ready = True

    def stop(self, context):
        self.ready = False

    def handle(self, ctx, params):
        import os
        from pathlib import Path

        from recursion_core.routing import config

        task = _task(params)
        if task is None:
            return {"code": "request_invalid", "detail": "params"}
        try:
            from recursion_core.daemon.control_adapter import ROUTES_FILE, RoutesUnreadable, load_routes
            from recursion_core.daemon.launcher import PlatformUnsupported
        except ImportError:
            return {"code": "unavailable", "detail": "routes_unavailable"}
        try:
            folder = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "recursion"
            raw = config.read_routing_file(folder / config.CONFIG_FILE)
            if raw is None:
                return {"code": "unavailable", "detail": "routing_not_configured"}
            inventory = ctx.call("route.list", {})
            if inventory.get("code") != "ok":
                return {"code": "unavailable", "detail": "detection_unavailable"}
            rows = _engine_rows(inventory)
            routes = load_routes(folder / ROUTES_FILE, wired_engines=tuple(rows))
            keys = _key_catalog(ctx.call("key.list", {}))
            loaded = config.load_config(raw, routes, keys)
            detection = _detection(rows, routes)
        except PlatformUnsupported:
            return {"code": "unavailable", "detail": "platform_unsupported"}
        except config.ConfigError as exc:
            return {"code": "unavailable", "detail": exc.code}
        except (config.RoutingUnreadable, RoutesUnreadable, OSError):
            return {"code": "unavailable", "detail": "routing_unreadable"}
        except (AttributeError, KeyError, TypeError, ValueError):
            return {"code": "unavailable", "detail": "detection_malformed"}
        out = self.explain(loaded, detection, task)
        if out["code"] == "ok":
            return {"code": "ok", "decision": out["decision"]}
        return {"code": out["code"], "detail": out["detail"]}

    def explain(self, config, detection, task):
        """Explain a validated snapshot without scheduling or trying another lane."""
        from dataclasses import asdict

        from recursion_core.routes.serving_profile import PROFILES
        from recursion_core.routing import router
        from recursion_core.subscription_routes.orchestration import evaluate_lane_posture

        selected = router.decide(config, detection, task)
        if not selected["ok"]:
            code = "request_invalid" if selected["code"] in ("bad_hand_pick", "bad_task") else "unavailable"
            return {"code": code, "detail": selected["code"], "reason": selected["reason"]}
        route = config.routes[selected["engine"]]["route"]
        if route.get("engine") != selected["engine"]:
            return {"code": "unavailable", "detail": "route_changed"}
        route["model"] = selected["model"]
        if selected["connection"]["kind"] == "api_key":
            route.setdefault("provider", selected["vendor"])
        posture = evaluate_lane_posture(route)
        profile = PROFILES.get(posture.profile_id)
        cache = None if profile is None else {
            "profile_id": profile.profile_id, "cache_mode": profile.cache_mode,
            "min_tokens": profile.min_tokens, "cache_ttl_s": profile.cache_ttl_s,
        }
        answer = {"decision": router.route_decision(selected), "posture": asdict(posture), "cache": cache}
        if not posture.ok:
            return {"code": "unavailable", "detail": posture.code, **answer}
        return {"code": "ok", **answer}


def _task(params):
    import re

    from recursion_core.routing.config import ENGINES, _model_ok

    task = dict(params)
    if task.keys() - {"session_id", "engine", "hand_pick", "task_kind", "tags"}:
        return None
    if "session_id" in task and (type(task["session_id"]) is not str
                                 or not re.fullmatch(r"ses-[A-Za-z0-9_-]{1,60}", task["session_id"])):
        return None
    if "engine" in task:
        engine = task.pop("engine")
        if engine not in ENGINES or "hand_pick" in task:
            return None
        task["hand_pick"] = {"engine": engine, "model": None}
    if "hand_pick" in task:
        pick = task["hand_pick"]
        if type(pick) is not dict or set(pick) != {"engine", "model"} or pick["engine"] not in ENGINES:
            return None
        if pick["model"] is not None and not _model_ok(pick["model"]):
            return None
    if "task_kind" in task and (type(task["task_kind"]) is not str or not task["task_kind"]):
        return None
    if "tags" in task and (type(task["tags"]) is not list or not all(type(t) is str and t for t in task["tags"])):
        return None
    return task


def _engine_rows(inventory):
    rows = {}
    for row in inventory["routes"]:
        if row.get("class") != "engine":
            continue
        name = row["engine"]
        if type(name) is not str or name in rows or type(row["configured"]) is not bool:
            raise ValueError("invalid engine inventory")
        rows[name] = row
    return rows


def _key_catalog(answer):
    # A daemon without key custody can still explain subscription-only configurations.
    if answer.get("code") == "unsupported":
        return {}
    if answer.get("code") != "ok":
        raise ValueError("key inventory unavailable")
    keys = {}
    for item in answer["keys"]:
        key = item["key_id"]
        if key in keys:
            raise ValueError("duplicate key id")
        keys[key] = {"provider": item["provider"]}
    return keys


def _detection(rows, routes):
    from recursion_core.daemon.control_adapter import NO_BAR_EVIDENCE
    from recursion_core.routes.contract import connection_key
    from recursion_core.routing.config import ENGINES

    def blocker(row, entry):
        if not row["configured"] or entry is None:
            return "route_not_configured"
        route = entry["route"]
        if row["sign_in"] != route["connection"]["kind"] or row["model"] != route["model"]:
            return "route_changed"
        breaker = row.get("breaker")
        if not isinstance(breaker, dict):
            return "breaker_unknown"
        if breaker.get("connection") != connection_key(route):
            return "route_changed"
        if breaker.get("state") != "closed" or breaker.get("tripped_in_store") is not False:
            return "breaker_open"
        if row.get("blocker") not in (None, "", NO_BAR_EVIDENCE):
            return "route_blocked"
        return None

    engines = {}
    for engine in ENGINES:
        if engine in rows:
            reason = blocker(rows[engine], routes.get(engine))
            engines[engine] = {"routable": reason is None, "reason": reason}
    return {"engines": engines}
