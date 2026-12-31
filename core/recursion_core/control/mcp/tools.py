"""The tools this slice serves: the four run verbs, exactly as ``control/mcp_tools.py`` describes them.

``control/mcp_tools.py`` (lane CONTROL's file) holds the four descriptors with their names, titles,
input schemas and marks by effect (decided Nov 7, "All picks"; stop ``destructiveHint: true``,
``openWorldHint: false``). This module reads them; it copies, renames and re-marks nothing, so there is
one source until the tool table projected from the method table replaces it (the lane's next branch).
Only these four are served: every one is implemented by the control API over the daemon's socket.

``check_arguments`` checks a call's arguments against the tool's own ``inputSchema`` before anything
is sent to the daemon: 2025-06-18 answers invalid arguments as a protocol error (``-32602``), and a call
that does not match what the server advertised must have no side effect. It knows only the schema
keywords the descriptors use; a descriptor with any other keyword, or with a known keyword whose value
is not of the form it reads (``minLength: "x"``, ``properties`` as a list, a ``maximum`` of NaN, which nothing
is over), is refused when the table is built (``SchemaUnsupported``), so a schema is never half checked. So is a
descriptor nested too deep to copy.
"""

from __future__ import annotations

import copy
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from recursion_core.control import mcp_tools

from .jsonrpc import shown

STOP_METHOD = "run.stop"

_SUPPORTED = frozenset({"type", "properties", "required", "additionalProperties", "minLength", "maxLength",
                        "minimum", "maximum"})
_TYPES = frozenset({"object", "string", "integer"})
_ATOMIC_TYPES = (str, int, float, bool, type(None))


class SchemaUnsupported(ValueError):
    """A descriptor's input schema uses a keyword ``check_arguments`` does not implement, or is nested too deep."""


def _clone_list(seq: list[Any]) -> list[Any]:
    out: list[Any] = []
    append = out.append
    for v in seq:
        vt = type(v)
        if vt is str or vt is int or vt is bool or v is None or vt is float:
            append(v)
        elif vt is dict:
            append(_clone_dict(v))
        elif vt is list:
            append(_clone_list(v))
        else:
            append(_clone_json(v))
    return out


def _clone_dict(mapping: dict[Any, Any]) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    try:
        for k, v in mapping.items():
            vt = type(v)
            if vt is str or vt is int or vt is bool or v is None or vt is float:
                out[k] = v
            elif vt is dict:
                out[k] = _clone_dict(v)
            elif vt is list:
                out[k] = _clone_list(v)
            else:
                out[k] = _clone_json(v)
    except RecursionError:  # a plugin's descriptor: refused like any other the server cannot serve
        raise SchemaUnsupported("a descriptor is nested too deep") from None
    return out


def _clone_json(value: Any) -> Any:
    """Fast deep-clone for JSON schema/descriptor trees (100% isolated copy without deepcopy overhead)."""

    t = type(value)
    if t is str or t is int or t is bool or value is None or t is float:
        return value
    if t is dict:
        return _clone_dict(value)
    if t is list:
        return _clone_list(value)
    if t is tuple:
        return tuple(_clone_json(v) for v in value)
    return copy.deepcopy(value)


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    method: str
    descriptor: dict  # the ``tools/list`` entry, as control/mcp_tools.descriptors() gives it

    @property
    def input_schema(self) -> dict:
        return self.descriptor["inputSchema"]

    @property
    def is_stop(self) -> bool:
        return self.method == STOP_METHOD


def _require_supported(schema: Any, where: str) -> None:
    """Refuse a schema ``check_arguments`` would not check completely: an unknown keyword, or a known one
    whose value is not of the form it reads."""

    if type(schema) is not dict and not isinstance(schema, Mapping):
        raise SchemaUnsupported(f"{where}: a schema must be an object")
    if not (schema.keys() <= _SUPPORTED):
        unknown = set(schema) - _SUPPORTED
        raise SchemaUnsupported(f"{where}: unsupported keyword(s) {sorted(unknown)}")
    kind = schema.get("type")
    if not isinstance(kind, str) or kind not in _TYPES:  # a list or an object is unhashable
        raise SchemaUnsupported(f"{where}: type must be one of {sorted(_TYPES)}")
    if "additionalProperties" in schema and schema["additionalProperties"] is not False:
        raise SchemaUnsupported(f"{where}: additionalProperties may only be false")
    for key in ("minLength", "maxLength"):
        if key in schema and (type(schema[key]) is not int or schema[key] < 0):
            raise SchemaUnsupported(f"{where}: {key} must be a whole number of at least 0")
    for key in ("minimum", "maximum"):
        if key in schema and (isinstance(schema[key], bool) or not isinstance(schema[key], (int, float))
                              or (isinstance(schema[key], float) and not math.isfinite(schema[key]))):
            raise SchemaUnsupported(f"{where}: {key} must be a number")
    if "required" in schema and (not isinstance(schema["required"], list)
                                 or any(not isinstance(n, str) for n in schema["required"])):
        raise SchemaUnsupported(f"{where}: required must be a list of names")
    if "properties" in schema:
        props = schema["properties"]
        if type(props) is not dict and not isinstance(props, Mapping):
            raise SchemaUnsupported(f"{where}: properties must be an object")
        for name, sub in props.items():
            _require_supported(sub, f"{where}.{name}")


def _build_legacy_templates() -> tuple[tuple[str, str, dict[str, Any]], ...]:
    descriptors = {d["name"]: d for d in mcp_tools.descriptors()}
    templates: list[tuple[str, str, dict[str, Any]]] = []
    for entry in mcp_tools.TOOLS:
        descriptor = _clone_json(descriptors[entry["name"]])
        _require_supported(descriptor["inputSchema"], entry["name"])
        if descriptor["inputSchema"].get("type") != "object":
            raise SchemaUnsupported(f"{entry['name']}: a tool's input schema must be an object")
        templates.append((entry["name"], entry["method"], descriptor))
    return tuple(templates)


_DEFAULT_LEGACY_TOOLS = mcp_tools.TOOLS
_DEFAULT_LEGACY_DESCRIPTORS = mcp_tools.descriptors
_CACHED_LEGACY_TEMPLATES = _build_legacy_templates()


def tool_table() -> tuple[Tool, ...]:
    """The served tools, in the order control/mcp_tools.py lists them."""

    if mcp_tools.TOOLS is _DEFAULT_LEGACY_TOOLS and mcp_tools.descriptors is _DEFAULT_LEGACY_DESCRIPTORS:
        return tuple(Tool(name, method, _clone_dict(desc)) for name, method, desc in _CACHED_LEGACY_TEMPLATES)
    return tuple(Tool(name, method, desc) for name, method, desc in _build_legacy_templates())


def _type_ok(kind: str, value: Any) -> bool:
    # Exactly: a subclass brings its own ``len`` and ``in``, and could pass a check its content breaks.
    if kind == "object":
        return type(value) is dict
    if kind == "string":
        return type(value) is str
    # "integer": a JSON integer. bool is an int in Python and is not one; 1.0 is refused, as run.list refuses it.
    return type(value) is int


def check_arguments(schema: Mapping, value: Any, path: str = "arguments") -> str | None:
    """The first way ``value`` breaks ``schema``, as one line, or ``None`` when it conforms."""

    kind = schema["type"]
    if not _type_ok(kind, value):
        return f"{path} must be {'an' if kind[0] in 'aeiou' else 'a'} {kind}"
    if kind == "object":
        properties = schema.get("properties", {})
        for name in schema.get("required", ()):
            if name not in value:
                return f"{path}.{name} is required"
        if schema.get("additionalProperties") is False:
            for name in value:
                if name not in properties:
                    return f"{path}.{shown(str(name))} is not a known argument"
        for name, sub in properties.items():
            if name in value:
                problem = check_arguments(sub, value[name], f"{path}.{name}")
                if problem is not None:
                    return problem
    elif kind == "string":
        if "minLength" in schema and len(value) < schema["minLength"]:
            return f"{path} must be at least {schema['minLength']} character(s) long"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return f"{path} must be at most {schema['maxLength']} character(s) long"
    else:
        if "minimum" in schema and value < schema["minimum"]:
            return f"{path} must be at least {schema['minimum']}"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{path} must be at most {schema['maximum']}"
    return None
