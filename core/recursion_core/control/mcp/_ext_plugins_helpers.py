"""Host discovery, capability normalization and MCP plugin wire formats."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any


def host_modules(host: Any, target: str | None = None) -> Iterator[tuple[str, Any]]:
    """Keep discovery order, but let a live check stop at the requested plugin."""
    loader = getattr(host, "loader", None)
    snapshot = getattr(loader, "active_plugins", None)
    if callable(snapshot):
        items = snapshot()
        if isinstance(items, (tuple, list)):
            for item in items:
                pid = getattr(item, "plugin_id", None)
                if isinstance(pid, str) and (target is None or pid == target):
                    module = getattr(item, "module", None)
                    if module is not None:
                        yield pid, module
        return

    active = getattr(loader, "_active", None)
    from_loader = isinstance(active, Mapping)
    if not from_loader:
        active = getattr(host, "_modules", None)
        if not isinstance(active, Mapping):
            return
    if target is not None and type(active) is dict:
        try:
            items = ((target, active[target]),)
        except KeyError:
            return
    else:
        items = sorted(active.items())
    for pid, item in items:
        if target is None or pid == target:
            module = getattr(item, "module", None) if from_loader else item
            if module is not None or not from_loader:
                yield pid, module


def capability_sequence(raw: Sequence, problem: str) -> tuple[frozenset[str] | None, str | None]:
    items = []
    for item in raw:
        if type(item) is not str:
            return None, problem
        if name := item.strip():
            items.append(name)
    return frozenset(items), None


def admit(abi: Any, grant: Any, needs: tuple) -> tuple:
    declaration = abi.Declaration(needs=needs)
    admission = abi.admit(declaration, grant)
    required = tuple(sorted(declaration.needs))
    for cap in required:
        admission.check_use(cap)
    permissions = tuple(c[7:] for c in required if c.startswith("plugin."))
    return declaration, permissions, admission, required


def spec_schemas(spec: Mapping, validated: dict, resolve: Callable) -> tuple:
    """Keep shared schemas alive for the export and reuse only their validated templates."""
    raw = spec.get("inputSchema")
    if type(raw) is not dict:
        return raw, None, None
    key = id(raw)
    previous = validated.get(key)
    if previous is not None and previous[0] is raw:
        return raw, previous[1], None
    *copies, template = resolve(raw, str(spec["name"]))
    if template is not None:
        validated[key] = raw, template
    return raw, None, copies


def breaker_fields(source: Mapping[str, Any]) -> tuple[str | None, str | None, dict | None]:
    """A present but invalid value must be refused even without a breaker."""
    run_id, conn = source.get("run_id"), source.get("connection")
    if "run_id" in source and (type(run_id) is not str or not run_id):
        return None, None, {"code": "request_invalid", "reason": "run_id_invalid",
                            "detail": "run_id must be a non-empty string"}
    if "connection" in source and (type(conn) is not str or not conn):
        return None, None, {"code": "request_invalid", "detail": "connection must be a non-empty string"}
    return run_id, conn, None


def descriptor(name: str, title: str, description: str, schema: dict[str, Any],
               read_only: bool, destructive: bool) -> dict[str, Any]:
    return {
        "name": name, "title": title, "description": description, "inputSchema": schema,
        "annotations": {
            "title": title, "readOnlyHint": read_only, "destructiveHint": destructive,
            "idempotentHint": read_only, "openWorldHint": False,
        },
    }
