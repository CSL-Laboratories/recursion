"""Control MCP tool descriptors and dispatch (CSL-798, candidate). See README.md.

Each tool is one control API method; ``call_tool`` forwards to ``ControlAPI.call`` and adds nothing,
so the MCP face has no Stop path of its own. Every annotation is set explicitly (PRODUCT.md 055cc7a5,
O41, decided Nov 7 "All picks"; Q48 is recorded on F60, CSL-762):

* read tools: ``readOnlyHint: true``, ``destructiveHint: false``, ``idempotentHint: true``,
  ``openWorldHint: false``;
* stop: ``destructiveHint: true`` (ending a run is not an additive update), ``openWorldHint: false``
  (it only ends a local run), ``readOnlyHint: false``, ``idempotentHint: true`` (a repeat stop sends
  nothing);
* start: ``readOnlyHint: false``, ``destructiveHint: false``, ``openWorldHint: true`` (the agent it
  launches may reach the network), ``idempotentHint: false``.

Codex asks before stop in Auto mode and refuses it under ``codex exec`` unless the operator's config
sets stop's per-tool ``approval_mode = "approve"``; see ``codex_config.py``. No MCP transport is
implemented here, and nothing talks to a real Codex or Claude Code client.
"""

from __future__ import annotations

import json

from recursion_core.control.api import (LIST_LIMIT_MAX, REQUEST_INVALID, SUCCESS_CODES, ArgumentError, ControlAPI,
                                       control_params)

_RUN_ID = {"type": "object", "properties": {"run_id": {"type": "string", "minLength": 1}},
           "required": ["run_id"], "additionalProperties": False}
# run.list paging (ADV1-5): both optional; with neither, every run is listed.
_LIST = {"type": "object",
         "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": LIST_LIMIT_MAX},
                        "after": {"type": "string", "minLength": 1}},
         "additionalProperties": False}
_START = {
    "type": "object",
    "properties": {"tenant": {"type": "string"}, "engine": {"type": "string"}, "prompt": {"type": "string"},
                   "client_key": {"type": "string"}},
    "required": ["tenant", "engine", "prompt"],
    "additionalProperties": False,
}

READ = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
STOP = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False}
START = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}

STOP_TOOL = "recursion_run_stop"
UNAVAILABLE = "control_api_unavailable"
NAME_SHOWN_MAX = 128  # characters of an unknown tool's name that its refusal repeats

# The ONE place that says which answer codes are not errors (``isError`` false), per control method. A Stop
# that answers ``pending`` (a member still lives) or ``ended`` (the run had ended already), and an interrupt that
# answers ``pending``, are truthful answers, not failed calls: a model must not read them as "it did not happen".
# The codes are the published method table's for each method (schemas/control/v1/methods.table.v1.json, #368:
# run.stop and session.stop answer stopped, pending or ended; session.interrupt answers ok or pending). Every
# other method keeps the control API's SUCCESS_CODES (started, ok, stopped). Lane MCP's server reads this through
# ``is_error`` (the Liaison's ruling on MCP's Q2, Nov 15, 4:22 PM).
NOT_ERRORS: dict[str, frozenset[str]] = {
    "run.stop": frozenset({"stopped", "pending", "ended"}),
    "session.stop": frozenset({"stopped", "pending", "ended"}),
    "session.interrupt": frozenset({"ok", "pending"}),
}


def is_error(method: str, answer: object) -> bool:
    """Whether ``answer``, the control API's answer to ``method``, is an error for ``isError``. An answer that is not
    an object, or carries no code of the method's non-error set, is an error. A code that is not a string (a JSON
    array or object, say) is an error before any set is asked: it could not be one of the codes, and an unhashable
    one would raise in the lookup (round 1 of #430, Codex GPT-6 Astra and GPT-6.1 Sol, R1). The type is checked
    exactly, so a ``str`` subclass is an error too, and its own hash and equality are never asked. ``method`` is
    looked up exactly: no case folding or trimming; a method that is not exactly a ``str`` (a subclass, a list) is an
    error before the lookup, for the same reason (round 1 of #430, DeepSeek V4.1 Flash, F1 and F2); a method the
    mapping does not name keeps ``SUCCESS_CODES``."""

    code = answer.get("code") if isinstance(answer, dict) else None
    if type(code) is not str or type(method) is not str:
        return True
    return code not in NOT_ERRORS.get(method, SUCCESS_CODES)

TOOLS = (
    {"name": "recursion_run_list", "method": "run.list", "title": "List runs",
     "description": "List runs and their states, in run_id order. A page that is not the last carries "
                    "next_after; pass it back as after for the next page. Read only.",
     "inputSchema": _LIST, "annotations": READ},
    {"name": "recursion_run_status", "method": "run.status", "title": "Run status",
     "description": "Read one run's state. Read only.", "inputSchema": _RUN_ID, "annotations": READ},
    {"name": "recursion_run_start", "method": "run.start", "title": "Start a run",
     "description": "Start an agent run on an engine route.", "inputSchema": _START, "annotations": START},
    {"name": STOP_TOOL, "method": "run.stop", "title": "Stop a run",
     "description": "Stop a run. Answers 'stopped' only when cleanup is confirmed; otherwise 'pending'.",
     "inputSchema": _RUN_ID, "annotations": STOP},
)


def descriptors() -> list[dict]:
    """``tools/list`` entries: name, title, description, inputSchema and annotations (title included)."""

    out = []
    for tool in TOOLS:
        annotations = {"title": tool["title"], **tool["annotations"]}
        out.append({"name": tool["name"], "title": tool["title"], "description": tool["description"],
                    "inputSchema": json.loads(json.dumps(tool["inputSchema"])), "annotations": annotations})
    return out


def call_tool(api: ControlAPI, name: str, arguments: dict | None) -> dict:
    """``tools/call``: forward to the control API and return its answer verbatim as structured content. ``isError``
    is ``is_error(method, answer)``: a Stop answering ``pending`` or ``ended`` is not an error.

    ``name`` is exactly a ``str``: a subclass's own equality could pick a tool its text does not name. An answer
    that is no object, or that JSON cannot encode, reads ``control_api_unavailable`` with ``delivered: "unknown"``:
    the call was made, and what it did is not known. A non-finite number goes through as it came: the server's
    strict writer refuses that whole reply (``mcp/server.py``, "the answer is not JSON")."""

    tool = next((t for t in TOOLS if t["name"] == name), None) if type(name) is str else None
    if tool is None:
        detail = name[:NAME_SHOWN_MAX] if type(name) is str else "tool_name_invalid"
        return {"content": [{"type": "text", "text": json.dumps({"code": "method_unknown", "detail": detail})}],
                "isError": True}
    try:  # the advertised inputSchema is enforced here, before the API is called at all
        arguments = control_params(tool["method"], arguments)
    except ArgumentError as err:
        result = {"code": REQUEST_INVALID, "detail": str(err)}
    else:
        result = api.call(tool["method"], arguments)
    if not isinstance(result, dict):
        result = {"code": UNAVAILABLE, "delivered": "unknown", "detail": "answer_not_object"}
    try:
        text = json.dumps(result, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        result = {"code": UNAVAILABLE, "delivered": "unknown", "detail": "answer_not_serializable"}
        text = json.dumps(result, sort_keys=True)
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": result, "isError": is_error(tool["method"], result)}
