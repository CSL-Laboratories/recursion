"""Producer-owned plain-English recovery entries for Control MCP harness extensions.

``control/recovery.py`` ``render_answer`` prefers ``errors[0]["message"]`` and
``errors[0]["recovery"]`` when present on a refusal or error answer. Keeping extension
recovery guidance here lets Code-Mode, plugin MCP tools, and the external MCP client bridge
emit canonical top-level codes from ``control/recovery.py`` without growing that file.
"""

from __future__ import annotations

__all__ = ["ext_errors"]

_ENTRIES: dict[str, tuple[str, str]] = {
    "request_invalid": (
        "The extension request contains invalid fields or exceeds the control frame limits.",
        "Check the tool schema, use finite JSON values and reduce the size or nesting of the arguments.",
    ),
    "method_unknown": (
        "The requested extension method is unavailable.",
        "Use tools/list to check the methods advertised by this daemon.",
    ),
    "effect_context_mismatch": (
        "The approval names a different run or connection.",
        "Use the run and connection shown in the approved effect or request a new approval.",
    ),
    "connection_tripped": (
        "The connection breaker has stopped tool calls.",
        "Check the connection status and resolve the cause of the trip before retrying.",
    ),
    "undeclared_capability": (
        "The tool requested a capability outside its declaration.",
        "Use only capabilities declared and granted to this tool.",
    ),
    "core_poisoned_restart_required": (
        "The runtime has stopped accepting tool calls after a health check failed.",
        "Inspect daemon diagnostics, correct the cause and restart the daemon.",
    ),
    "core_poisoned_gil_enabled": (
        "Plugin execution requires a free-threaded runtime.",
        "Start the daemon with free-threaded Python and -X gil=0.",
    ),
    "call_timeout": (
        "The external MCP call exceeded its deadline.",
        "Check the server's responsiveness and the configured deadline before retrying.",
    ),
    "transport_failed": (
        "The external MCP transport could not complete the request.",
        "Check the configured command and the server's input and output streams.",
    ),
    "host_persistence_error": (
        "The host could not report its persistence configuration.",
        "Check daemon diagnostics and the service settings for this platform.",
    ),
    "platform_invalid": (
        "The platform name is invalid.",
        "Use linux, darwin or win32.",
    ),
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
        "This action requires an operator approval gate and none is configured on this runtime.",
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
        "The approval payload does not match the tool or action and its arguments.",
        "Request a fresh approval bound to the exact tool or action and canonical arguments_sha256.",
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
    "computer_use_refused": (
        "The computer-use action was refused by observation policy, budget, health, breaker, or approval checks.",
        "Read reason in the answer to see which computer-use guard refused the action, then satisfy that guard.",
    ),
    "computer_use_invalid": (
        "The computer-use request arguments failed strict validation and no desktop action ran.",
        "Verify the action name, bounded integer coordinates, allowlisted buttons/keys, and UTF-8 text limits.",
    ),
    "observe_disabled": (
        "Desktop observation (screenshot or accessibility tree) is disabled by default on this bridge.",
        "Enable allow_observe explicitly on the ComputerUseBridge policy before requesting observation.",
    ),
    "computer_use_disabled": (
        "Computer-use actions are disabled by default on this daemon until explicitly enabled.",
        "Opt in via computer_use.enabled in owner-only mcp-extensions.json or RECURSION_MCP_HOST_TOOLS=1.",
    ),
    "approval_required": (
        "This mutating action requires an operator approval_id and bound effect, and none was supplied.",
        "Request operator approval for the exact canonical effect and pass approval_id and effect together.",
    ),
    "approval_not_granted": (
        "The supplied approval is still pending or was denied, so no mutating action ran.",
        "Wait for an operator approval decision on the drawn effect before retrying.",
    ),
    "approval_unknown": (
        "This daemon has no record of the supplied approval.",
        "Request approval for this action and use the returned approval ID on the same daemon.",
    ),
    "approval_replayed": (
        "The supplied approval was already consumed once and cannot be reused.",
        "Request a fresh operator approval for any new mutating action.",
    ),
    "approval_expired": (
        "The supplied approval passed its deadline before use, so no action ran.",
        "Request a fresh operator approval and submit the action before it expires.",
    ),
    "approval_vetoed": (
        "The operator vetoed this effect digest, so the action is permanently blocked.",
        "Do not retry a vetoed intent; create a distinct new action only if the operator asks.",
    ),
    "approval_digest_mismatch": (
        "The supplied approval covers a different effect than the one presented.",
        "Pass the exact canonical effect object that was drawn for that approval_id.",
    ),
    "step_budget_exceeded": (
        "The computer-use session reached its configured maximum step budget.",
        "Start a new session or raise the configured step cap only under operator supervision.",
    ),
    "rate_budget_exceeded": (
        "The computer-use session reached its per-minute action rate cap.",
        "Pause briefly until the rolling one-minute window clears before retrying.",
    ),
    "screenshot_too_large": (
        "The captured screenshot exceeded the 720 KB payload limit for the 1 MiB control frame and was refused.",
        "Reduce capture dimensions or capture format size so the encoded screenshot fits inside the 1 MiB frame.",
    ),
    "host_desktop_unavailable": (
        "No live local desktop display or native host input backend is available on this host.",
        "Run on a host with an active local display session or configure a headless desktop backend.",
    ),
    "computer_use_fatal_exit": (
        "A computer-use backend raised a process-exit or interrupt signal and was contained.",
        "Inspect daemon logs and restart the daemon after checking the desktop backend.",
    ),
    "computer_use_error": (
        "The computer-use backend raised an unexpected error while executing the request.",
        "Inspect the detail field and check the desktop backend status with action='status'.",
    ),
    "host_persistence_refused": (
        "The cross-OS host persistence request was refused by platform, path, lock, or ACL checks.",
        "Inspect reason and detail in the answer and ensure the state directory is owner-only.",
    ),
    "already_running": (
        "Another daemon instance already holds the single-instance persistence lock.",
        "Stop the existing daemon instance cleanly before starting another one for this state root.",
    ),
    "state_dir_mode": (
        "The state directory permissions are open beyond owner-only mode 0700.",
        "Restrict the state directory to owner-only permissions (chmod 700 THE_PATH) and retry.",
    ),
    "owner_mismatch": (
        "The state directory or lock file is owned by a different user account.",
        "Choose a state directory owned by the current operator account and retry.",
    ),
    "reparse_point": (
        "A symbolic link, junction, or reparse point was found on the state directory path.",
        "Point the state directory at a direct real folder with no links or junctions on the path.",
    ),
    "symlink_refused": (
        "A symbolic link was found where a real owner-only state directory or lock file is required.",
        "Replace the link with a real owner-only directory or choose a clean state path.",
    ),
    "dacl_refused": (
        "The Windows state directory DACL is not a protected current-user-only ACL.",
        "Use a fresh local state directory under LOCALAPPDATA with owner-only DACL permissions.",
    ),
    "localappdata_missing": (
        "The Windows local application data path is missing or absent on disk.",
        "Provide an existing absolute local directory path on a local disk and retry.",
    ),
    "unknown_action": (
        "The requested extension action name is not recognized.",
        "Check the tool schema and supply one of the documented action names.",
    ),
}

for _reason in ("mcp_message_too_large", "mcp_server_gone", "mcp_output_failed", "mcp_client_shut",
                "mcp_protocol_unsupported", "mcp_initialize_refused", "mcp_server_cut_off",
                "mcp_call_abandoned", "mcp_bad_answer", "mcp_session_not_open", "protocol_error"):
    _ENTRIES[_reason] = _ENTRIES["mcp_client_error"]
_ENTRIES["mcp_call_timeout"] = _ENTRIES["mcp_server_start_timeout"] = _ENTRIES["call_timeout"]
_ENTRIES["invalid_argument"] = _ENTRIES["action"] = _ENTRIES["request_invalid"]
_ENTRIES["address_refused"] = _ENTRIES["mcp_client_refused"]
for _reason in ("run_unknown", "run_not_owned", "run_connection_mismatch", "run_binding_mismatch"):
    _ENTRIES[_reason] = (
        "The daemon could not match this run to the requested plugin and connection.",
        "Check the active run ID and use the plugin and connection bound to that run.",
    )
_ENTRIES["run_faulted"] = (
    "The connection breaker has stopped this run.",
    "Review the run failure before starting another run.",
)
for _reason in ("host_only", "not_granted", "reserved_capability", "undeclared_failure"):
    _ENTRIES[_reason] = _ENTRIES["undeclared_capability"]
for _reason in ("control_char_refused", "disallowed_button", "disallowed_modifier", "disallowed_key",
                "unexpected_argument"):
    _ENTRIES[_reason] = _ENTRIES["computer_use_invalid"]
for _reason in ("host_desktop_failed", "screenshot_invalid", "invalid_screenshot_png"):
    _ENTRIES[_reason] = _ENTRIES["computer_use_error"]
for _reason in ("posix_platform_required", "state_dir_missing", "path_refused", "lock_failed", "not_regular",
                "not_a_directory", "path_mismatch", "flock_unavailable", "state_dir_unavailable"):
    _ENTRIES[_reason] = _ENTRIES["host_persistence_refused"]
for _reason in ("effect_amount", "effect_currency", "effect_fields", "effect_kind", "effect_noncanonical",
                "effect_payload", "effect_scope"):
    _ENTRIES[_reason] = (
        "The approval effect does not match the required schema.",
        "Check all effect fields, including the run, connection, scope, currency, amount and payload.",
    )
_ENTRIES["unavailable"] = (
    "The requested extension service is unavailable.",
    "Check the reported reason and the service status on this host.",
)
_ENTRIES["scope_refused"] = (
    "The requested extension action was refused.",
    "Check the refusal reason and the permissions required by this action.",
)
_ENTRIES["engine_error"] = (
    "The extension could not complete the operation.",
    "Inspect the reported reason and daemon diagnostics before retrying.",
)


def ext_errors(kind: str, reason: str = "") -> list[dict[str, str]]:
    """Return one producer-owned ``errors`` entry for ``control.recovery.render_answer``."""

    entry = _ENTRIES.get(reason) if type(reason) is str else None
    if entry is None:
        entry = _ENTRIES.get(kind if type(kind) is str else "", _ENTRIES["plugin_refused"])
    return [{"message": entry[0], "recovery": entry[1]}]
