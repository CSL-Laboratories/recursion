"""Producer-owned plain-English recovery entries for Control MCP harness extensions.

``control/recovery.py`` ``render_answer`` prefers ``errors[0]["message"]`` and
``errors[0]["recovery"]`` when present on a refusal or error answer. Keeping extension
recovery guidance here lets Code-Mode, plugin MCP tools, and the external MCP client bridge
emit canonical top-level codes from ``control/recovery.py`` without growing that file.
"""

from __future__ import annotations

__all__ = ["ext_errors"]

_ENTRIES: dict[str, tuple[str, str]] = {
    "codemode_refused": (
        "The Code-Mode cell was refused by the lint, capability grant, step, payload, or deadline guard.",
        "Check refused in the answer and keep the cell within the allowed subset, explicit non-S0 grants, "
        "and step or deadline limits.",
    ),
    "plugin_refused": (
        "The plugin tool call was refused by capability admission, live permission, breaker, health, "
        "or approval checks.",
        "Read reason in the answer to see which security gate refused the call, then satisfy that gate.",
    ),
    "plugin_permission_revoked": (
        "The plugin is no longer active or no longer holds the live permission required for this tool.",
        "Inspect the plugin status and live grants with recursiond --human doctor before retrying.",
    ),
    "tool_not_granted": (
        "That plugin tool is not admitted on this daemon and was refused by default.",
        "Verify the plugin is loaded with its grant and that the tool name appears in tools/list.",
    ),
    "approval_gate_unconfigured": (
        "This plugin tool requires an operator approval gate and none is configured on this runtime.",
        "Run the tool on a daemon composition with an active ApprovalGate before retrying.",
    ),
    "effect_plugin_mismatch": (
        "The approval effect names a different plugin than the tool being called.",
        "Request a fresh approval whose effect names the exact plugin that owns the tool.",
    ),
    "effect_kind_mismatch": (
        "The approval effect kind does not match the effect kind required by this tool.",
        "Request a fresh approval matching the tool's declared effect kind.",
    ),
    "effect_arguments_mismatch": (
        "The approval effect payload does not match the tool name and canonical arguments_sha256.",
        "Request a fresh approval bound to the exact tool name and canonical arguments_sha256.",
    ),
    "plugin_fatal_exit": (
        "A plugin tool raised a process-exit or interrupt signal inside the daemon and was contained.",
        "Inspect daemon logs and remove the misbehaving plugin before restarting the daemon.",
    ),
    "result_too_large": (
        "The plugin tool JSON result exceeded the response size limit and was refused.",
        "Narrow the tool arguments or filter output inside the plugin so the result fits the limit.",
    ),
    "plugin_error": (
        "The plugin tool handler raised an error or returned non-JSON output.",
        "Inspect the detail field and verify the plugin handler returns plain JSON values.",
    ),
    "mcp_client_refused": (
        "The external MCP server call was refused by the allowlist or safe-transport policy.",
        "Configure the server in an owner-only mcp-extensions.json with an absolute non-shell stdio command.",
    ),
    "server_not_allowlisted": (
        "The requested external MCP server is not on this daemon's allowlist.",
        "Add the server to owner-only mcp-extensions.json using an absolute non-shell stdio command.",
    ),
    "tool_not_allowlisted": (
        "The requested tool is not in that external MCP server's allowed_tools list.",
        "Call only tools admitted in that server's allowed_tools entry in mcp-extensions.json.",
    ),
    "unsafe_transport": (
        "The external MCP request attempted an unsupported or ad-hoc transport override.",
        "Use only allowlisted server_id entries configured with an absolute non-shell stdio command.",
    ),
    "mcp_client_error": (
        "The external MCP client session failed to connect, negotiate, or answer within its deadline.",
        "Verify the allowlisted external MCP server starts cleanly and speaks MCP JSON-RPC over stdio.",
    ),
    "mcp_server_error": (
        "The allowlisted external MCP server returned a JSON-RPC error for the tool call.",
        "Read error and detail in the answer and verify the external MCP tool arguments.",
    ),
}


def ext_errors(kind: str, reason: str = "") -> list[dict[str, str]]:
    """Return one producer-owned ``errors`` entry for ``control.recovery.render_answer``."""

    entry = _ENTRIES.get(reason) or _ENTRIES.get(kind) or _ENTRIES["plugin_refused"]
    return [{"message": entry[0], "recovery": entry[1]}]
