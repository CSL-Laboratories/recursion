"""Control API call wrapper for TUI surfaces."""

from __future__ import annotations

import json

from recursion_core.tui import protocol as p


def call_api(api, method: str, params: dict) -> dict:
    """One control API call. A transport failure becomes a typed answer, not a crash."""

    try:
        # run.list follows next_after to the last page, as the CLI's list does (ADV1-5).
        answer = p.list_all_runs(api.call, params) if method == "run.list" else api.call(method, dict(params))
    except Exception as err:  # the API client's own failure is shown as unavailable, never as success
        return {"code": p.UNAVAILABLE, "detail": type(err).__name__}
    if not isinstance(answer, dict):
        return {"code": p.UNAVAILABLE, "detail": "answer_not_object"}
    try:
        return json.loads(json.dumps(answer, default=str))  # keep the view independent of API state
    except (TypeError, ValueError, OverflowError, RecursionError):
        return {"code": p.UNAVAILABLE, "detail": "answer_not_serializable"}
