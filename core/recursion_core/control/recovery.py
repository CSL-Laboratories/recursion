"""Plain-English recovery for the typed codes the core emits (UX-1A). Standard library only: json and re.

A table keyed by existing codes: a one-line ``summary``, ``next_steps`` (copy-paste commands, or a sentence to
say) and an ``audience_hint`` (consumer or operator). Only renderers read it: no answer, no code, no exit status
and no JSON byte changes because this module exists. It never runs anything: it imports json and re and nothing
else, and a step is text a person may copy. No step names a way to loosen a setting, accept a risk or widen a
permission (control/tests/test_recovery.py holds all three).

The rows that speak about Python hold on both runtimes of the daemon. A refusal that judges a build defers to its
own ``detail``, which the running version writes: free-threaded CPython 3.14 only in earlier versions, and CPython
3.12 to 3.14 with the GIL as well in later ones. The steps use python3.14t, which every version accepts.

The data the coverage test reads is kept here, so a later pull request that adds a code adds its row here and
edits no test: ``INDIRECT`` (a code emitted through a tuple, a finding or another module, with the file that
spells it), ``PENDING`` (a code an open pull request adds), ``EXCLUDED`` (a token the scan finds that is never
a top-level code, with its reason) and ``NEW`` (codes this module answers itself).
"""

from __future__ import annotations

import json
import re

CONSUMER, OPERATOR = "consumer", "operator"
SUCCESS = frozenset({"ok", "started", "stopped"})
STDIN_MAX = 65536
_DETAIL_MAX = 400
_CODE_SHAPE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_RUN_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_ACTIONS = frozenset({"install", "upgrade", "uninstall", "provision"})
_ENGINES = frozenset({"claude_code", "codex", "pi", "hermes", "opencode"})  # routes.contract.ENGINES; a test holds it
_NOTES = {"THE_PATH": "THE_PATH is the path named in detail."}
_SGR_RED, _SGR_YELLOW, _SGR_GREEN, _SGR_OFF = "\x1b[1;31m", "\x1b[1;33m", "\x1b[1;32m", "\x1b[0m"

# The step legend: a key names one command a person may copy.
_K = {
    "K1": "recursiond --human doctor",
    "K2": "recursiond up",
    "K3": "recursiond install",
    "K4": "recursiond upgrade",
    "K5": "systemctl --user status recursion-daemon.service",
    "K6": "journalctl --user -u recursion-daemon.service -n 50 --no-pager",
    "K7": "recursion-control list",
    "K8": "recursion-control status RUN_ID",
    "K9": "recursion-control stop RUN_ID",
    "K10": "recursion-control conditions",
    "K11": "loginctl enable-linger \"$USER\"",
    "K12": "systemctl --user show-environment",
    "K13": "env -u XDG_CONFIG_HOME recursiond ACTION",
    "K14": "env -u XDG_STATE_HOME recursiond ACTION",
    "K15": "ls -ld THE_PATH",
    "K16": "chmod go-w THE_PATH",
    "K17": "chmod 700 THE_PATH",
    "K18": "${EDITOR:-vi} ~/.config/recursion/routes.json",
    "K19": "chmod 600 ~/.config/recursion/routes.json",
    "K20": "python3.14t -m venv ~/.local/share/recursion/venv",
    "K21": "~/.local/share/recursion/venv/bin/pip install \".[plugins]\"",
    "K22": "~/.local/share/recursion/venv/bin/recursiond install",
    "K23": "systemctl --user cat recursion-daemon.service",
    "K24": "systemctl --user disable --now recursion-daemon.service",
    "K25": "recursiond uninstall",
    "K26": "chmod 600 ~/.config/recursion/authority/anchor.key",
    "K27": "chmod go-w ~/.config/recursion/plugins",
    "K28": "systemctl --user restart recursion-daemon.service",
    "K29": "recursiond import --from codex --dry-run",
    "K30": "command -v python3.14t",
    "K31": "df -h ~",
    "K33": "getent passwd \"$USER\"",
    "K34": "cd ~ && recursiond observe",
    "K35": "env -u XDG_STATE_HOME recursiond observe",
    "K36": "ls -l ~/.config/systemd/user/recursion-daemon.service",
    "K37": "chmod go-w ~/.config/systemd/user/recursion-daemon.service",
    "K38": "ls -ld ~/.local/state/recursion/plugin-security",
    "K39": "recursion-control start --help",
    "K40": "ls -l ~/.local/state/recursion/plugin-security/breaker.sqlite3",
    "K43": "timedatectl status",
}

_C, _O = CONSUMER, OPERATOR
# code -> (audience, summary, steps); a step is a _K key or "say:<sentence>".
CATALOGUE = {
    "platform_unsupported": (
        _C,
        "Recursion's daemon runs only on Linux with a systemd user session; nothing was done here.",
        (
            "say:Run Recursion on a Linux machine or VM that has systemd.",
        ),
    ),
    "build_not_free_threaded": (
        _C,
        "This Python build cannot run the daemon; detail says which builds this version of Recursion accepts.",
        (
            "K30",
            "K20",
            "K21",
            "K22",
            "say:Any build the detail names works; the steps above use python3.14t, which every version of Recursion "
            "accepts.",
        ),
    ),
    "interpreter_unknown": (
        _C,
        "The Python interpreter could not be started, or it did not answer the build probe; nothing was written.",
        (
            "K1",
            "say:Check that the interpreter named in detail exists and runs, then install again from the environment "
            "Recursion is installed in.",
            "K22",
        ),
    ),
    "interpreter_not_free_threaded": (
        _C,
        "The interpreter the unit would run is not a build this version of Recursion accepts; detail says which "
        "builds it accepts.",
        (
            "K30",
            "K20",
            "K21",
            "K22",
            "say:Any build the detail names works; the steps above use python3.14t, which every version of Recursion "
            "accepts.",
        ),
    ),
    "not_installed": (
        _C,
        "That interpreter cannot import this copy of Recursion, so the unit could not start the daemon.",
        (
            "K21",
            "K22",
        ),
    ),
    "home_unknown": (
        _C,
        "Your home folder is not known (no password entry, or HOME is not absolute); nothing was read.",
        (
            "K33",
            "say:Run Recursion from a normal login account whose HOME is an absolute path.",
        ),
    ),
    "project_unknown": (
        _C,
        "The current folder is not an absolute path, so tool setup was not read.",
        (
            "K34",
        ),
    ),
    "state_home_unknown": (
        _C,
        "XDG_STATE_HOME is not usable (relative, a dot part, or a sign-in path); no record was written.",
        (
            "K35",
        ),
    ),
    "state_home_relative": (
        _C,
        "XDG_STATE_HOME is a relative path, so the state folder is not certain; nothing was written.",
        (
            "K14",
        ),
    ),
    "state_home_elsewhere": (
        _C,
        "XDG_STATE_HOME names another folder than ~/.local/state, where the unit keeps its state.",
        (
            "K14",
            "say:If a daemon already ran with that folder, stop it and move the folder to ~/.local/state/recursion "
            "first.",
        ),
    ),
    "state_home_invalid": (
        _C,
        "The state folder named for the unit holds a NUL or cannot be written as UTF-8, so nothing was installed.",
        (
            "K12",
            "K14",
            "say:Or point XDG_STATE_HOME at a folder whose name is plain UTF-8 text, then run it again.",
        ),
    ),
    "config_home_elsewhere": (
        _C,
        "XDG_CONFIG_HOME names another folder, so the user manager would not find the unit written here.",
        (
            "K12",
            "K13",
        ),
    ),
    "filesystem_error": (
        _C,
        "A file or folder could not be read or written (permission or disk space); earlier files stay.",
        (
            "K31",
            "K1",
        ),
    ),
    "folder_untrusted": (
        _C,
        "A folder Recursion uses is another user's, or group or world can write it; nothing was written there.",
        (
            "K15",
            "K16",
            "K17",
        ),
    ),
    "symlink_refused": (
        _C,
        "A folder on the way is a symbolic link; Recursion does not follow links for its own folders.",
        (
            "K15",
            "say:Replace the link with a real folder you own, then run the command again.",
        ),
    ),
    "not_a_directory": (
        _C,
        "Something that is not a folder sits where Recursion needs a folder.",
        (
            "K15",
            "say:Move that file away, then run the command again.",
        ),
    ),
    "not_regular": (
        _C,
        "A link or special file sits where the unit file must be; it was not followed.",
        (
            "K36",
            "say:Move it aside, then run the install again.",
            "K3",
        ),
    ),
    "too_large": (
        _C,
        "An existing unit or key file is larger than Recursion reads; it was not read.",
        (
            "K36",
            "say:Move the file aside, then run the install again.",
            "K3",
        ),
    ),
    "already_present": (
        _C,
        "A file already exists where a new one would be made; it was not overwritten.",
        (
            "K4",
        ),
    ),
    "unit_changed": (
        _C,
        "The unit file changed while it was being read.",
        (
            "say:Run the same command again.",
            "K23",
        ),
    ),
    "unit_differs": (
        _C,
        "The installed unit differs from what this version writes.",
        (
            "K4",
        ),
    ),
    "unit_untrusted": (
        _C,
        "The installed unit file is another user's, or group or world can write it.",
        (
            "K36",
            "K37",
        ),
    ),
    "unit_missing": (
        _C,
        "No Recursion unit is installed.",
        (
            "K3",
        ),
    ),
    "unit_state_elsewhere": (
        _C,
        "The installed unit keeps state in another folder than this command would use.",
        (
            "K23",
            "say:Run the command with the same XDG_STATE_HOME that the unit sets.",
        ),
    ),
    "unit_enabled": (
        _C,
        "The unit is still enabled, so it was not removed.",
        (
            "K24",
            "K25",
        ),
    ),
    "unit_not_ours": (
        _C,
        "The unit file at that path was not written by Recursion, so it was left in place.",
        (
            "K23",
            "say:Remove it yourself only if you know it is not needed.",
        ),
    ),
    "store_not_created": (
        _C,
        "A daemon store could not be created.",
        (
            "K1",
            "K38",
        ),
    ),
    "anchor_key_untrusted": (
        _C,
        "The install's authority key file is not owner-only.",
        (
            "K26",
        ),
    ),
    "anchor_key_invalid": (
        _O,
        "The install's authority key file is not a valid key.",
        (
            "K1",
            "say:Restore anchor.key from the backup that matches the ledger.",
        ),
    ),
    "anchor_is_csl_key": (
        _O,
        "The install's authority key is a CSL developer key, which is never bound as an install key.",
        (
            "say:Restore the install's own anchor.key from backup; never reuse a developer key.",
        ),
    ),
    "authority_anchor_disagrees": (
        _O,
        "The authority key, the ledger and install.json disagree; nothing was written.",
        (
            "K1",
            "say:Restore the key, the ledger and install.json from one backup.",
        ),
    ),
    "ledger_invalid": (
        _O,
        "The authority ledger cannot be read as a ledger.",
        (
            "K1",
            "say:Restore ledger.sqlite3 from backup.",
        ),
    ),
    "ledger_missing": (
        _O,
        "The authority ledger is missing, so no effect can be authorized.",
        (
            "K3",
        ),
    ),
    "ledger_anchor_mismatch": (
        _O,
        "The authority ledger is bound to another key than this install's.",
        (
            "K1",
            "say:Restore the key and the ledger from one backup.",
        ),
    ),
    "doctor_failed": (
        _C,
        "up stopped before starting anything because a doctor check failed.",
        (
            "K1",
        ),
    ),
    "systemctl_failed": (
        _C,
        "systemctl could not reload or start the user unit.",
        (
            "K5",
            "K6",
            "K11",
        ),
    ),
    "unconfirmed": (
        _C,
        "The unit was asked to start, but its control socket did not answer in time.",
        (
            "K5",
            "K6",
            "K2",
        ),
    ),
    "dry_run_required": (
        _C,
        "import only prints a proposal, so it needs the dry-run flag.",
        (
            "K29",
        ),
    ),
    "source_unknown": (
        _C,
        "import reads only codex, claude or cursor.",
        (
            "K29",
        ),
    ),
    "control_api_unavailable": (
        _C,
        "The daemon did not answer on its control socket; it is probably not running.",
        (
            "K2",
            "K5",
            "K6",
        ),
    ),
    "request_invalid": (
        _C,
        "A field of the request is missing or wrong (detail names it); nothing was started or changed.",
        (
            "K39",
            "say:Fix the field named in detail and run the command again.",
        ),
    ),
    "method_unknown": (
        _O,
        "This daemon does not know that method; the client and the daemon may be different versions.",
        (
            "K4",
            "K2",
        ),
    ),
    "run_unknown": (
        _C,
        "No run has that id.",
        (
            "K7",
        ),
    ),
    "start_failed": (
        _C,
        "The run did not start; start_error, when present, says why.",
        (
            "K7",
            "say:Read start_error.code in the answer, or pipe the answer to recursiond explain -.",
        ),
    ),
    "start_unconfirmed": (
        _C,
        "The engine may have started but its record was not written; Stop still reaches it.",
        (
            "K8",
            "K9",
        ),
    ),
    "registry_unavailable": (
        _C,
        "The run registry could not be read or written; nothing was launched.",
        (
            "K6",
            "K1",
        ),
    ),
    "pending": (
        _C,
        "Stop was asked but is not confirmed; processes of the run may still be alive.",
        (
            "K9",
            "K8",
        ),
    ),
    "unknown_op": (
        _O,
        "The client sent an operation the daemon does not know.",
        (
            "K4",
            "K2",
        ),
    ),
    "unavailable": (
        _C,
        "The daemon cannot serve this now: the feature is not in this build, or the daemon is shutting down (detail "
        "daemon_closing).",
        (
            "K5",
            "say:If detail is daemon_closing, wait for the restart and try again; otherwise use a build that includes "
            "the feature.",
        ),
    ),
    "unsupported": (
        _C,
        "The method is declared, but this daemon does not serve it yet.",
        (
            "say:Nothing is wrong with your setup; use a build that serves the method.",
        ),
    ),
    "conflict": (
        _C,
        "The request conflicts with the current state (for example, it was already decided).",
        (
            "say:Read the current state, then decide again.",
        ),
    ),
    "scope_refused": (
        _C,
        "The credential used has no scope for this action; nothing was done.",
        (
            "say:Run it from the owner's own session, or from a paired device that already has that scope.",
        ),
    ),
    "kind_unknown": (
        _O,
        "The credential kind is not one Recursion knows.",
        (
            "say:Use one of owner, internal, device, plugin, session or agent.",
        ),
    ),
    "kind_not_mintable": (
        _O,
        "Credentials of that kind are never minted on request.",
        (
            "say:Mint a credential of another kind.",
        ),
    ),
    "scopes_invalid": (
        _O,
        "The scopes asked for are not a valid set.",
        (
            "say:Ask only for read, run, approve or manage, each at most once.",
        ),
    ),
    "manage_never_granted": (
        _O,
        "The manage scope is never granted to this kind of credential.",
        (
            "say:Drop manage from the request.",
        ),
    ),
    "approve_never_granted": (
        _O,
        "The approve scope is never granted to this kind of credential.",
        (
            "say:Drop approve from the request.",
        ),
    ),
    "peer_invalid": (
        _O,
        "The connecting process could not be identified as this user.",
        (
            "say:Connect as the user that runs the daemon.",
        ),
    ),
    "principal_id_invalid": (
        _O,
        "The principal id does not have the documented shape.",
        (
            "say:Use a principal id of the documented shape.",
        ),
    ),
    "principal_id_reserved": (
        _O,
        "That principal id is reserved.",
        (
            "say:Pick another principal id.",
        ),
    ),
    "expiry_invalid": (
        _O,
        "The expiry is not a valid future time.",
        (
            "say:Give an expiry in the future, in the documented form.",
        ),
    ),
    "token_unknown": (
        _C,
        "This device's token is not known to the daemon (revoked, or never paired).",
        (
            "say:Pair this device again from the owner's session.",
        ),
    ),
    "auth_rate_limited": (
        _C,
        "Too many failed attempts; the daemon is slowing attempts down.",
        (
            "say:Wait a minute, then try again.",
        ),
    ),
    "store_unavailable": (
        _O,
        "A credential, approval or event store could not be opened.",
        (
            "K1",
            "K6",
        ),
    ),
    "launch_check": (
        _O,
        "A launch check registered by an extension refused this run.",
        (
            "K6",
        ),
    ),
    "launch_check_failed": (
        _O,
        "A launch check could not be completed, so the run was refused.",
        (
            "K6",
        ),
    ),
    "working_directory_failed": (
        _O,
        "The run's working folder could not be prepared.",
        (
            "K6",
            "K1",
        ),
    ),
    "route_not_configured": (
        _C,
        "No route is set up for engine ENGINE in routes.json, so nothing was started.",
        (
            "K18",
            "K1",
        ),
    ),
    "launch_refused": (
        _C,
        "The daemon will not launch this route: it has no credential custody for it, or a launch check refused it.",
        (
            "say:Use a subscription route for this engine; API-key helper and passthrough routes are not launched "
            "yet.",
            "K6",
        ),
    ),
    "breaker_store_unavailable": (
        _C,
        "The breaker store exists but cannot be opened, so every start is refused.",
        (
            "K1",
            "K40",
        ),
    ),
    "breaker_connection_unrepresentable": (
        _C,
        "The route's connection id cannot be stored, so limits on it could not be kept.",
        (
            "K18",
            "say:Use a connection id of letters, digits, dot, dash or underscore.",
        ),
    ),
    "breaker_model_unrepresentable": (
        _C,
        "The route's model name is too long, or holds a space or a non-ASCII character.",
        (
            "K18",
        ),
    ),
    "start_in_flight": (
        _C,
        "A start of this run is already in progress.",
        (
            "K8",
        ),
    ),
    "worker_start_failed": (
        _O,
        "The daemon could not start a worker for the run.",
        (
            "K6",
            "say:Run the start again; if it repeats, the journal says why.",
        ),
    ),
    "launch_timeout": (
        _C,
        "The engine did not start within the start timeout.",
        (
            "K7",
            "K6",
        ),
    ),
    "engine_exited": (
        _C,
        "The engine ended before it gave a result.",
        (
            "K8",
            "K6",
            "say:If the engine is not signed in inside its private home, sign in there.",
        ),
    ),
    "breaker_store_missing": (
        _C,
        "The breaker store is missing.",
        (
            "K3",
        ),
    ),
    "breaker_store_untrusted": (
        _C,
        "The breaker store is not this user's regular file.",
        (
            "K40",
            "say:Restore it as this user's regular file, from backup if needed; Recursion does not replace it.",
        ),
    ),
    "breaker_store_invalid": (
        _O,
        "The breaker store is damaged.",
        (
            "K1",
            "say:Restore breaker.sqlite3 from backup.",
        ),
    ),
    "plan_limit": (
        _C,
        "The connection reached its plan limit; Recursion fenced it until the reset.",
        (
            "K10",
            "say:Wait for the reset time shown, or use another route.",
        ),
    ),
    "short_fault": (
        _C,
        "The engine reported a short quota-like fault for this model; it is paused briefly.",
        (
            "K10",
            "say:Try again shortly.",
        ),
    ),
    "engine_error": (
        _C,
        "The engine reported an error that is not a limit.",
        (
            "K8",
            "K6",
        ),
    ),
    "auth_failed": (
        _C,
        "The engine is not signed in inside its private home, or that sign-in expired.",
        (
            "say:Sign in again inside ~/.local/state/recursion/homes/ENGINE (or "
            "$XDG_STATE_HOME/recursion/homes/ENGINE); your normal sign-in is not used.",
        ),
    ),
    "protocol_error": (
        _O,
        "The engine's output did not follow its protocol.",
        (
            "K6",
            "say:Update the engine CLI to a supported version.",
        ),
    ),
    "deadline_exceeded": (
        _C,
        "The run passed its route's deadline_s; this is Recursion's own deadline, not an engine fault.",
        (
            "K18",
            "say:Raise deadline_s for that route if runs need longer.",
        ),
    ),
    "breaker_open": (
        _C,
        "The connection's breaker is open after a limit; starts wait until it closes.",
        (
            "K10",
        ),
    ),
    "probe_in_flight": (
        _C,
        "A probe run is checking whether the limit has cleared; other starts wait.",
        (
            "K10",
            "say:Try again after the probe finishes.",
        ),
    ),
    "subscription_route_refused": (
        _C,
        "The route policy refused this subscription route's engine setup.",
        (
            "K6",
            "K1",
        ),
    ),
    "engine_unknown": (
        _C,
        "The route names an engine this build does not know.",
        (
            "K18",
            "say:Use an engine this build wires (claude_code or codex today).",
        ),
    ),
    "route_choice_required": (
        _C,
        "Recursion will not guess whether this Claude Code run bills your API key; you must answer.",
        (
            "say:If your Claude Code setup has no apiKeyHelper, set api_key_helper to absent on that route; otherwise "
            "keep this refusal.",
            "K18",
        ),
    ),
    "plugin_directory_untrusted": (
        _O,
        "The plugin config folder is another user's, or group or world can write it; every plugin was refused.",
        (
            "K27",
            "K1",
        ),
    ),
    "plugin_file_untrusted": (
        _O,
        "A plugin file is not this user's regular file, or group or world can write it.",
        (
            "K15",
            "K16",
        ),
    ),
    "plugin_file_too_large": (
        _O,
        "A plugin file is over the size limit; it was not read.",
        (
            "say:Ship a smaller plugin file.",
        ),
    ),
    "plugin_file_missing": (
        _O,
        "A file the plugin config names is missing.",
        (
            "K1",
        ),
    ),
    "plugin_file_unreadable": (
        _O,
        "A plugin file could not be read.",
        (
            "K15",
            "K1",
        ),
    ),
    "plugin_install_config_invalid": (
        _O,
        "The plugin install.json is not valid (detail names the field).",
        (
            "say:Fix the field named in detail in the plugin install.json.",
            "K1",
        ),
    ),
    "plugin_unknown": (
        _O,
        "No plugin has that id.",
        (
            "K1",
        ),
    ),
    "manifest_artifact_digest": (
        _O,
        "The plugin manifest's artifact digest is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_credential_mismatch": (
        _O,
        "The plugin manifest's credential list is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_dependency_lock": (
        _O,
        "The plugin manifest's dependency lock is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_fields": (
        _O,
        "The plugin manifest's set of fields is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_files": (
        _O,
        "The plugin manifest's file list is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_files_conflict": (
        _O,
        "The plugin manifest's file list (two entries conflict) is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_files_digest": (
        _O,
        "The plugin manifest's file digest is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_files_entry": (
        _O,
        "The plugin manifest's file entry is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_files_envelope": (
        _O,
        "The plugin manifest's file list envelope is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_files_path": (
        _O,
        "The plugin manifest's file path is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_credential_refs": (
        _O,
        "The plugin manifest's credential references are invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_install_scripts": (
        _O,
        "The plugin manifest's install scripts list is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_network_destinations": (
        _O,
        "The plugin manifest's network destinations are invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_interface": (
        _O,
        "The plugin manifest's interface is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_invalid": (
        _O,
        "The plugin manifest's content is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_network_mismatch": (
        _O,
        "The plugin manifest's network list is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_permission_order": (
        _O,
        "The plugin manifest's permission order is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_plugin_id": (
        _O,
        "The plugin manifest's plugin id is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_plugin_id_reserved": (
        _O,
        "The plugin manifest's plugin id (reserved) is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_runtime": (
        _O,
        "The plugin manifest's runtime is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_schema": (
        _O,
        "The plugin manifest's schema is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_unknown_permission": (
        _O,
        "The plugin manifest's permission (unknown) is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "manifest_version": (
        _O,
        "The plugin manifest's version is invalid; the plugin was not loaded.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "grant_invalid": (
        _O,
        "A grant in the plugin install.json is invalid.",
        (
            "say:Fix the grant named in detail in the plugin install.json.",
        ),
    ),
    "permission_reserved": (
        _O,
        "The manifest asks for a permission reserved to the core.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "runtime_reserved": (
        _O,
        "The manifest names a runtime reserved to the core.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "package_compiled_file_prefix": (
        _O,
        "The plugin package holds a compiled file it may not hold; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_file_digest_mismatch": (
        _O,
        "The plugin package has a file whose digest differs from the manifest; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_file_missing": (
        _O,
        "The plugin package is missing a file the manifest lists; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_file_unlisted": (
        _O,
        "The plugin package has a file the manifest does not list; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_file_unreadable": (
        _O,
        "The plugin package has a file that could not be read; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_file_untrusted": (
        _O,
        "The plugin package has a file that is not this user's or that others can write; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_folder_changed": (
        _O,
        "The plugin package folder changed while it was read; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "package_open_files_exhausted": (
        _O,
        "Too many files were open to read the plugin package.",
        (
            "say:Close other programs or raise the open-file limit, then load again.",
        ),
    ),
    "artifact_digest_mismatch": (
        _O,
        "The plugin artifact's digest differs from the manifest; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "artifact_not_bytes": (
        _O,
        "The plugin artifact is not a byte string; it was not loaded.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "grant_unbound": (
        _O,
        "A grant is not bound to this plugin; it was not used.",
        (
            "say:Fix the grant in the plugin install.json.",
        ),
    ),
    "reserved_credential": (
        _O,
        "The plugin names a credential reserved to the core.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "reserved_destination": (
        _O,
        "The plugin names a destination reserved to the core.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "plugin_already_active": (
        _O,
        "That plugin is already loaded.",
        (
            "say:Nothing to do; it is running.",
        ),
    ),
    "plugin_compile_failed": (
        _O,
        "The plugin code did not compile.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "plugin_import_failed": (
        _O,
        "The plugin code could not be imported.",
        (
            "say:Rebuild and re-sign the plugin package.",
        ),
    ),
    "core_poisoned_gil_enabled": (
        _O,
        "A plugin turned the GIL on; the plugin core is stopped until the daemon restarts.",
        (
            "K28",
        ),
    ),
    "core_poisoned_restart_required": (
        _O,
        "The plugin core is stopped after an earlier fault and needs a daemon restart.",
        (
            "K28",
        ),
    ),
    "runtime_gil_build_refused": (
        _O,
        "The plugin runtime's free-threaded check refuses an interpreter built with the GIL.",
        (
            "K20",
            "K21",
            "K22",
        ),
    ),
    "runtime_gil_enabled": (
        _O,
        "The GIL is on in this process, so the plugin runtime refuses to run.",
        (
            "K28",
        ),
    ),
    "runtime_requires_cpython_314t": (
        _O,
        "The plugin runtime's free-threaded check needs free-threaded CPython 3.14 (python3.14t); this interpreter is "
        "another build.",
        (
            "K20",
            "K21",
            "K22",
        ),
    ),
    "signature_backend_unavailable": (
        _O,
        "The signature backend is not installed, so no plugin signature can be checked.",
        (
            "say:Install the signature backend named in plugin_security/README.md.",
            "K1",
        ),
    ),
    "malformed_public_key": (
        _O,
        "A trusted public key is malformed.",
        (
            "say:Fix the key in trusted_keys of the plugin install.json.",
        ),
    ),
    "invalid_key_id": (
        _O,
        "A key id is not in the documented form.",
        (
            "say:Fix the key id in the plugin install.json or the manifest.",
        ),
    ),
    "profile_actions": (
        _O,
        "The authority profile's action list is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_budgets": (
        _O,
        "The authority profile's budgets are invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_envelope": (
        _O,
        "The authority profile's envelope is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_fields": (
        _O,
        "The authority profile's set of fields is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_id": (
        _O,
        "The authority profile's id is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_issuer_or_permission": (
        _O,
        "The authority profile's issuer or permission is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_model": (
        _O,
        "The authority profile's model is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_noncanonical": (
        _O,
        "The authority profile's encoding is not canonical; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_scope": (
        _O,
        "The authority profile's scope is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_signature_invalid": (
        _O,
        "The authority profile's signature does not verify; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_window": (
        _O,
        "The authority profile's validity window is invalid; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_id_rebound": (
        _O,
        "The authority profile's id was already bound to other content; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_expired": (
        _C,
        "The authority profile has expired; nothing was authorized.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_not_yet_valid": (
        _C,
        "The authority profile is not valid yet; nothing was authorized.",
        (
            "K43",
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_action_not_permitted": (
        _C,
        "The profile does not permit this action; nothing was done.",
        (
            "say:Nothing ran; ask the issuer only if the action is meant to be allowed.",
        ),
    ),
    "profile_currency_mismatch": (
        _O,
        "The effect's currency differs from the profile's.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "profile_model_mismatch": (
        _O,
        "The effect's model differs from the profile's.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "profile_plugin_mismatch": (
        _O,
        "The profile was issued for another plugin.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "profile_scope_mismatch": (
        _O,
        "The effect's scope differs from the profile's.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "authority_unconfigured": (
        _O,
        "No authority ledger is set up, so no effect can be authorized.",
        (
            "K3",
        ),
    ),
    "amount_invalid": (
        _O,
        "The effect's amount is not a valid amount.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "budget_max_effect_exceeded": (
        _C,
        "The effect is larger than the profile allows for one effect; it did not run.",
        (
            "say:Ask for a smaller amount.",
        ),
    ),
    "budget_total_exceeded": (
        _C,
        "The profile's total budget is used up; the effect did not run.",
        (
            "say:Ask the profile's issuer for a new signed profile.",
        ),
    ),
    "clock_invalid": (
        _O,
        "The system clock reading is not usable, so no effect was authorized.",
        (
            "K43",
        ),
    ),
    "idempotency_key_invalid": (
        _O,
        "The effect's idempotency key is invalid.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_replayed": (
        _O,
        "This effect was already carried out once; it was not run again.",
        (
            "say:Nothing to do; the first run stands.",
        ),
    ),
    "effect_amount": (
        _O,
        "The effect's amount is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_currency": (
        _O,
        "The effect's currency is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_fields": (
        _O,
        "The effect's set of fields is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_kind": (
        _O,
        "The effect's kind is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_noncanonical": (
        _O,
        "The effect's encoding is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_payload": (
        _O,
        "The effect's payload is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_scope": (
        _O,
        "The effect's scope is invalid; it was not shown for approval.",
        (
            "say:Fix the plugin's effect request.",
        ),
    ),
    "effect_kind_unmapped": (
        _O,
        "The effect's kind has no mapping in the plugin protocol.",
        (
            "say:Update the plugin to this build's protocol.",
        ),
    ),
    "approval_expired": (
        _C,
        "The approval timed out before it was answered; nothing ran.",
        (
            "say:Ask for the action again.",
        ),
    ),
    "approval_vetoed": (
        _C,
        "The approval was declined; nothing ran.",
        (
            "say:Ask again only if you mean it.",
        ),
    ),
    "approval_already_decided": (
        _C,
        "That approval was already answered.",
        (
            "say:Nothing to do; the first answer stands.",
        ),
    ),
    "approval_digest_mismatch": (
        _C,
        "The action changed after it was shown for approval; it was not run.",
        (
            "say:Review the new action and answer it again.",
        ),
    ),
    "approval_not_granted": (
        _C,
        "The action was not approved, so it did not run.",
        (
            "say:Ask for the action again if it is still wanted.",
        ),
    ),
    "approval_replayed": (
        _O,
        "This approval was already used once; it cannot be used again.",
        (
            "say:Ask for a new approval.",
        ),
    ),
    "approval_required": (
        _C,
        "This action needs an approval first.",
        (
            "say:Answer the approval prompt; then the action runs.",
        ),
    ),
    "approval_requires_operator": (
        _C,
        "Only the owner can answer this approval.",
        (
            "say:Answer it from the owner's own session.",
        ),
    ),
    "approval_unknown": (
        _C,
        "No approval has that id.",
        (
            "say:Check the id against the open approvals.",
        ),
    ),
    "decision_invalid": (
        _O,
        "The approval answer is not a valid decision.",
        (
            "say:Answer with one of the decisions the prompt offers.",
        ),
    ),
    "record_invalid": (
        _O,
        "An approval record is damaged.",
        (
            "K1",
            "K6",
        ),
    ),
    "store_failed": (
        _O,
        "A store write failed (the approval store or the event store), so the change was not kept.",
        (
            "K1",
            "K6",
        ),
    ),
    "call_args_invalid": (
        _O,
        "The plugin host channel refused this: the call arguments are invalid.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "call_not_offered": (
        _O,
        "The plugin host channel refused this: the call was not offered by the host.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "call_reserved": (
        _O,
        "The plugin host channel refused this: the call name is reserved.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "call_unknown": (
        _O,
        "The plugin host channel refused this: the call is unknown.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "caller_forged": (
        _O,
        "The plugin host channel refused this: the caller field was forged.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "caller_not_effect_plugin": (
        _O,
        "The plugin host channel refused this: the caller is not an effect plugin.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "message_invalid": (
        _O,
        "The plugin host channel refused this: the message is invalid.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "message_reserved": (
        _O,
        "The plugin host channel refused this: the message name is reserved.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "message_unknown": (
        _O,
        "The plugin host channel refused this: the message is unknown.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "message_wrong_side": (
        _O,
        "The plugin host channel refused this: the message came from the wrong side.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "load_too_large": (
        _O,
        "The plugin host channel refused this: the load message is too large.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "end_reentered": (
        _O,
        "The plugin host channel refused this: the end message was sent twice.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "protocol_args_invalid": (
        _O,
        "The plugin host channel refused this: the protocol arguments are invalid.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "protocol_request_invalid": (
        _O,
        "The plugin host channel refused this: the protocol request is invalid.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "protocol_unknown_op": (
        _O,
        "The plugin host channel refused this: the protocol operation is unknown.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "host_only": (
        _O,
        "The plugin host channel refused this: the operation is for the host only.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "call_failed": (
        _O,
        "A host call failed; detail says why.",
        (
            "K6",
        ),
    ),
    "core_internal_error": (
        _O,
        "An internal error in the plugin core; nothing was carried out.",
        (
            "K6",
            "K1",
        ),
    ),
    "permission_required": (
        _O,
        "The plugin asked for something it was not granted; nothing ran.",
        (
            "say:Nothing ran; a permission is granted only in the plugin install.json, by its owner.",
        ),
    ),
    "handover_refused": (
        _O,
        "A handover between the plugin and the core was refused.",
        (
            "say:Update the plugin to the host channel version this build speaks.",
        ),
    ),
    "noncanonical_value": (
        _O,
        "A value is not in canonical form (csl-cj/v0).",
        (
            "say:Fix the plugin to send canonical values.",
        ),
    ),
    "address_refused": (
        _O,
        "The destination address was refused; nothing was sent.",
        (
            "say:Nothing was sent; send only to granted destinations.",
        ),
    ),
    "destination_not_granted": (
        _O,
        "The destination is not granted to this plugin; nothing was sent.",
        (
            "say:Nothing was sent; send only to granted destinations.",
        ),
    ),
    "destination_reserved": (
        _O,
        "The destination is reserved to the core; nothing was sent.",
        (
            "say:Nothing was sent; send only to granted destinations.",
        ),
    ),
    "connection_tripped": (
        _C,
        "This connection is fenced after a limit.",
        (
            "K10",
        ),
    ),
    "connection_not_tripped": (
        _O,
        "The connection is not fenced, so there is nothing to release.",
        (
            "say:Nothing to do.",
        ),
    ),
    "invalid_model_version": (
        _O,
        "The model version is not one the breaker can record.",
        (
            "K18",
        ),
    ),
    "probe_lease_held": (
        _O,
        "Another probe holds the lease for this connection.",
        (
            "say:Try again after the probe finishes.",
        ),
    ),
    "run_connection_mismatch": (
        _O,
        "The run is bound to another connection than the one named.",
        (
            "K8",
        ),
    ),
    "run_faulted": (
        _O,
        "The run is already marked faulted.",
        (
            "K8",
        ),
    ),
    "run_not_owned": (
        _O,
        "The run is not owned by the caller.",
        (
            "say:Act on the run from the session that started it.",
        ),
    ),
    "untyped_breaker_event": (
        _O,
        "A breaker event had no typed kind; it was ignored.",
        (
            "K6",
        ),
    ),
    "revocation_not_durable": (
        _O,
        "The revocation store could not make a change durable.",
        (
            "K1",
        ),
    ),
    "revocation_store_busy": (
        _C,
        "The revocation store changed while it was read.",
        (
            "K1",
        ),
    ),
    "revocation_store_invalid": (
        _O,
        "The revocation store is damaged; every plugin is refused.",
        (
            "K1",
            "say:Restore revoked.sqlite3 from backup.",
        ),
    ),
    "revocation_store_legacy": (
        _O,
        "A legacy revocation store is kept as it is and not rewritten.",
        (
            "K1",
        ),
    ),
    "revocation_store_missing": (
        _O,
        "The revocation store is missing; after install that refuses every plugin.",
        (
            "say:Restore the revocation store; a missing store after install refuses every plugin.",
        ),
    ),
    "action": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "anchor_key": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "anchor_public_key": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "exec_arg": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "exec_args": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "path_escapes": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "paths": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "relative_path": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "root": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "roots": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "unit": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "method_not_allowed": (
        _O,
        "Only the three operator inspect reads are served here.",
        (
            "say:Call one of the three operator inspect reads.",
        ),
    ),
    "source_unavailable": (
        _O,
        "The source for this read raised; nothing was read.",
        (
            "say:Check the host that supplies this read, then read again.",
        ),
    ),
    "source_invalid": (
        _O,
        "The source for this read answered in the wrong shape; nothing is shown.",
        (
            "say:Fix the source to follow the source contract.",
        ),
    ),
    "row_invalid": (
        _O,
        "A row is not a flat dict of JSON scalars; the whole read is withheld.",
        (
            "say:Fix the source rows, then read again.",
        ),
    ),
    "venue_refused": (
        _O,
        "A source or row names a venue this surface does not serve; the whole read is withheld.",
        (
            "say:Serve only paper or stock rows, each from a source of the same venue.",
        ),
    ),
    "stale_or_unreconciled": (
        _O,
        "The source marks these rows stale or unreconciled.",
        (
            "say:Refresh or reconcile the source, then read again.",
        ),
    ),
    "request_too_large": (
        _O,
        "The request line is over the size cap.",
        (
            "say:Send one short JSON object line.",
        ),
    ),
    "request_timeout": (
        _O,
        "The request line did not arrive before the read deadline.",
        (
            "say:Send the whole request line at once.",
        ),
    ),
    "busy": (
        _C,
        "Too many connections are open; this one was not served.",
        (
            "say:Retry after a short wait.",
        ),
    ),
    "peer_refused": (
        _O,
        "The connecting process is not the socket owner's user.",
        (
            "say:Connect as the user that runs the server.",
        ),
    ),
    "reply_too_large": (
        _O,
        "The answer is over the reply size cap; nothing is shown.",
        (
            "say:Have the source return fewer rows.",
        ),
    ),
    "core_unavailable": (
        _O,
        "This daemon has no plugin core boundary (its breaker store could not be opened), so no core request of a "
        "plugin was served.",
        (
            "K1",
            "K40",
        ),
    ),
    "disposable_host_required": (
        _O,
        "The installed-mode evidence run writes to the real config and state folders, so it refuses without its "
        "disposable-host flag.",
        (
            "say:Run it only on a throwaway host, and pass the disposable-host flag there.",
        ),
    ),
    "filesystem_unsafe": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "install_running": (
        _C,
        "Another install, upgrade or uninstall for this home is running; this one waited, then stopped.",
        (
            "say:Wait for the other one to finish, then run the command again.",
        ),
    ),
    "pqc_backend_unavailable": (
        _O,
        "The installed signature backend cannot check post-quantum (ML-DSA) signatures.",
        (
            "say:Install the signature backend named in plugin_security/README.md.",
            "K1",
        ),
    ),
    "store_filesystem_unsupported": (
        _C,
        "A store folder is on a filesystem where SQLite's write-ahead log can damage a database, so nothing was made "
        "there.",
        (
            "K1",
            "say:Keep the state folder on a local disk; detail names the folder and its filesystem.",
        ),
    ),
    "store_ground_changed": (
        _C,
        "The filesystem under a store folder changed while install was making it; nothing was kept there.",
        (
            "say:Run the command again.",
        ),
    ),
    "store_ground_undecided": (
        _C,
        "Recursion could not tell which filesystem holds a store folder, so it made nothing there.",
        (
            "K1",
            "say:Read the reason in detail, fix it, then run the command again.",
        ),
    ),
    "verifier_backend_already_resolved": (
        _O,
        "The signature backend was already chosen in this process and cannot be switched now.",
        (
            "K28",
        ),
    ),
    "verifier_backend_unknown": (
        _O,
        "The signature backend name is not one this build knows.",
        (
            "say:Use a backend named in plugin_security/README.md.",
        ),
    ),
    "runtime_requires_X_gil_0": (
        _O,
        "The free-threaded plugin runtime check needs the interpreter started with -X gil=0.",
        (
            "say:Start the free-threaded daemon through its unit or recursiond serve; both pass -X gil=0.",
        ),
    ),
    "store_absent": (
        _O,
        "The approval queue has no event store composed, so it refuses every approval request.",
        (
            "K6",
            "K1",
        ),
    ),
    "prompt_not_shown": (
        _C,
        "This approval request was not opened on this surface before it was answered, so the answer was refused.",
        (
            "say:Open the request first, then answer the revision and digest it showed.",
        ),
    ),
    "list_incomplete": (
        _C,
        "The run list could not be read in full (detail says why), so no partial list is shown.",
        (
            "K7",
            "K6",
        ),
    ),
    "env_refused": (
        _O,
        "The environment policy refused the engine's child environment; nothing was launched.",
        (
            "K6",
            "K1",
        ),
    ),
    "gil_build_refused": (
        _O,
        "A route launch check refused an interpreter built with the GIL.",
        (
            "K1",
            "say:Report the code with the doctor output; the daemon's own start check is the doctor row "
            "interpreter.free_threaded.",
        ),
    ),
    "own_loop_route_refused": (
        _O,
        "An own-loop subscription route (copilot or nous) was refused; detail names the rule.",
        (
            "K18",
            "K6",
        ),
    ),
    "host_gil_enabled": (
        _O,
        "A plugin host read the GIL as on around a load or call, so its result was withheld (detail says whether the "
        "work ran).",
        (
            "K6",
            "say:Update or remove the plugin the journal names, then restart the daemon.",
            "K28",
        ),
    ),
    "host_start_refused": (
        _O,
        "A plugin host could not be started, so the plugin was not loaded.",
        (
            "K6",
            "K1",
        ),
    ),
    "plugin_wall_unproven": (
        _O,
        "The plugin wall could not be proven on this host, so no plugin was loaded or run.",
        (
            "K1",
            "K6",
        ),
    ),
    "signature_invalid": (
        _O,
        "A plugin's signature does not verify against its key, so it was not loaded as signed.",
        (
            "say:Reinstall the plugin from its signed package.",
        ),
    ),
    "signer_not_on_trusted_list": (
        _O,
        "The plugin's signing key is not in trusted_keys, so it was not loaded as signed.",
        (
            "say:Install only plugins signed by a key in trusted_keys of the plugin install.json.",
        ),
    ),
    "signer_key_revoked": (
        _O,
        "The plugin's signing key is revoked, so it was not loaded as signed.",
        (
            "say:Get a release signed by a key that is not revoked.",
        ),
    ),
    "signer_key_id_collision": (
        _O,
        "A trusted key shares the plugin key's id but is another key, so the plugin was not loaded as signed.",
        (
            "say:Compare trusted_keys in the plugin install.json with the developer's published key.",
        ),
    ),
    "commit_outcome_unknown": (
        _O,
        "An event store commit failed partway; the change may or may not be kept, and the store refuses until it is "
        "reopened.",
        (
            "K28",
            "K6",
        ),
    ),
    "declaration_changed": (
        _O,
        "A lane declared its event-store tables again with another version or shape; this is a build mismatch.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "declaration_made_no_table": (
        _O,
        "An internal rule of the event store refused a lane declaration; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "declaration_statement_made_nothing": (
        _O,
        "An internal rule of the event store refused a lane declaration; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "declaration_wrote_rows": (
        _O,
        "An internal rule of the event store refused a lane declaration; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "declared_once": (
        _O,
        "An internal rule of the event store refused a lane declaration; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "nested_transaction": (
        _O,
        "An internal rule of the event store refused a transaction; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "transaction_not_active_for_caller": (
        _O,
        "An internal rule of the event store refused a transaction; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "transactions_active": (
        _O,
        "An internal rule of the event store refused a transaction; this is a bug, not your setup.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "foreign_keys_not_set": (
        _O,
        "The SQLite build would not turn on foreign keys, which the event store needs, so the store was not opened.",
        (
            "K6",
            "K1",
        ),
    ),
    "synchronous_not_set": (
        _O,
        "The SQLite build would not take the synchronous setting the event store needs, so the store was not opened.",
        (
            "K6",
            "K1",
        ),
    ),
    "wal_not_available": (
        _O,
        "The event store's folder does not support SQLite's write-ahead log, so the store was not opened.",
        (
            "say:Keep the state folder on a local disk.",
            "K6",
        ),
    ),
    "not_an_event_store": (
        _O,
        "The event store file is not an event store (another file at its name, or damaged), so it was not opened.",
        (
            "K6",
            "say:Restore it from backup; Recursion does not replace it.",
        ),
    ),
    "receipt_exists": (
        _O,
        "A receipt for this command id is kept already; a receipt is never replaced.",
        (
            "say:Nothing to do; the first answer stands.",
        ),
    ),
    "store_closed": (
        _O,
        "The event store is closed because the daemon is stopping.",
        (
            "K5",
            "say:Wait for the restart, then try again.",
        ),
    ),
    "store_corrupt": (
        _O,
        "The event store failed its integrity check, so it was not opened.",
        (
            "K6",
            "say:Restore the event store from backup; Recursion does not repair it.",
        ),
    ),
    "store_in_use": (
        _C,
        "Another process holds the event store, so this daemon did not open it.",
        (
            "K5",
            "say:Run one daemon per user; stop the other one first.",
        ),
    ),
    "store_schema_too_new": (
        _O,
        "The event store was written by a newer Recursion; this version does not read it.",
        (
            "say:Use the newer Recursion that wrote it, or restore an older store from backup.",
        ),
    ),
    "store_schema_too_old": (
        _O,
        "The event store was written by an older Recursion, and this version does not migrate it.",
        (
            "K6",
            "say:Report the code with the journal lines.",
        ),
    ),
    "transaction_aborted": (
        _O,
        "An event store transaction was aborted, so nothing in it was kept.",
        (
            "say:Run the same command again.",
        ),
    ),
    "unsupported_platform": (
        _O,
        "The event store needs a POSIX file lock, which this system lacks.",
        (
            "say:Run Recursion on Linux.",
        ),
    ),
    "state_dir_not_a_folder": (
        _O,
        "The daemon's state folder is not a folder, so no event store was opened.",
        (
            "K15",
            "say:Put a real folder you own at that path, then restart the daemon.",
        ),
    ),
    "GIL_REENABLED_FAULT": (
        _O,
        "Free-threaded daemon only: a module turned the GIL back on, so plugin dispatch is closed until restart; Stop "
        "and the control API still work.",
        (
            "K6",
            "say:Update or remove the plugin or module the journal names.",
            "K28",
        ),
    ),
    "page_size_unexpected": (
        _O,
        "The event store file has a page size this version does not use, so it was not opened and nothing in it was "
        "changed.",
        (
            "K6",
            "say:Restore the event store from backup; Recursion does not rewrite it.",
        ),
    ),
    "read_in_transaction": (
        _O,
        "A read of the event store was asked for inside an open write on the same thread, so it was refused.",
        (
            "K6",
            "say:Report this with the journal lines; the caller is at fault, not your data.",
        ),
    ),
    "reader_not_read_only": (
        _O,
        "SQLite would not make the event store's reader read-only, so the store was not opened for reads.",
        (
            "K6",
            "K1",
        ),
    ),
    "ready_group_failed": (
        _O,
        "A grouped event store write failed, so this change was not kept.",
        (
            "say:Try again; if it repeats, restart the daemon.",
            "K28",
            "K6",
        ),
    ),
    "ready_group_interrupted": (
        _O,
        "A grouped event store write was interrupted, so this change was not kept.",
        (
            "K28",
            "K6",
        ),
    ),
    "ready_outcome_unknown": (
        _O,
        "An event store write was interrupted before its outcome was known; the change may or may not be kept.",
        (
            "K28",
            "K6",
        ),
    ),
    "recursive_triggers_not_set": (
        _O,
        "The SQLite build would not turn on recursive triggers, which the event store needs, so the store was not "
        "opened.",
        (
            "K6",
            "K1",
        ),
    ),
    "store_sqlite_wal_bug": (
        _O,
        "This Python's SQLite has a known write-ahead log reset bug, so no store was opened; detail names the "
        "version.",
        (
            "K6",
            "say:Install Recursion with a Python built on an SQLite that detail does not name.",
        ),
    ),
    "generation_exists": (
        _O,
        "A plugin generation with the next number already exists, so nothing was installed or changed.",
        (
            "say:Run the command again; if it repeats, look at the plugin-generations folder in the config folder.",
        ),
    ),
    "generation_missing": (
        _O,
        "The plugin generation to go back to is missing, so nothing was changed.",
        (
            "say:Install the release you want instead of going back a generation.",
        ),
    ),
    "generation_unreadable": (
        _O,
        "A plugin generation could not be read (damaged or changed outside Recursion), so nothing was changed.",
        (
            "K1",
            "say:Restore the config folder from backup, or install the plugin again.",
        ),
    ),
    "grant_flag": (
        _O,
        "The grant choice given to the plugin install was not a yes or a no, so nothing was installed.",
        (
            "say:Pass the grant option once, or leave it out to be asked.",
        ),
    ),
    "install_busy": (
        _O,
        "Another plugin install, update or removal holds the lock, so nothing was done.",
        (
            "say:Wait for the other command to finish, then try again.",
        ),
    ),
    "install_unreadable": (
        _O,
        "The plugin install file could not be read, so nothing was changed.",
        (
            "K1",
            "say:Restore the config folder from backup, or install the plugin again.",
        ),
    ),
    "plugin_already_disabled": (
        _O,
        "That plugin is already disabled; nothing changed.",
        (
            "say:Enable it instead if you want it back.",
        ),
    ),
    "plugin_id_reserved": (
        _O,
        "That plugin id is a name Recursion keeps for itself, so it was not installed.",
        (
            "say:Pick a release with another plugin id.",
        ),
    ),
    "plugin_not_disabled": (
        _O,
        "That plugin is not disabled; nothing changed.",
        (
            "say:Disable it instead if you want it off.",
        ),
    ),
    "plugin_not_in_registry": (
        _O,
        "The registry has no plugin with that id, so nothing was installed.",
        (
            "say:Check the id against the registry's list and try again.",
        ),
    ),
    "plugin_not_installed": (
        _O,
        "No installed plugin has that id, so nothing changed.",
        (
            "say:List the installed plugins and check the id.",
        ),
    ),
    "release_artifact_digest_mismatch": (
        _O,
        "The release's artifact differs from the digest its manifest names, so it was not installed.",
        (
            "say:Ask the registry's publisher for a corrected release; do not install this one.",
        ),
    ),
    "release_label": (
        _O,
        "The release carries a label this version does not know, so it was not installed.",
        (
            "say:Install a release with a known label, or update Recursion.",
        ),
    ),
    "release_manifest_digest_mismatch": (
        _O,
        "The release's manifest differs from the digest the registry lists, so it was not installed.",
        (
            "say:Ask the registry's publisher for a corrected release; do not install this one.",
        ),
    ),
    "release_not_active": (
        _O,
        "The registry lists no active release of that plugin, so nothing was installed.",
        (
            "say:Name a version the registry lists as active.",
        ),
    ),
    "release_not_in_registry": (
        _O,
        "The registry has no release of that plugin with that version, so nothing was installed.",
        (
            "say:Check the version against the registry and try again.",
        ),
    ),
    "release_plugin_id_mismatch": (
        _O,
        "The release's manifest names another plugin id than the one asked for, so it was not installed.",
        (
            "say:Ask the registry's publisher for a corrected release; do not install this one.",
        ),
    ),
    "release_version": (
        _O,
        "The release's version is not a folder name every system can carry, so it was not installed.",
        (
            "say:Ask the registry's publisher for a release with a plain version.",
        ),
    ),
    "release_withdrawn": (
        _O,
        "That release is withdrawn by its registry, so it was not installed; detail says more.",
        (
            "say:Install a newer active release; detail names one when the registry lists it.",
        ),
    ),
    "rollback_unavailable": (
        _O,
        "There is no earlier plugin generation to go back to, so nothing was changed.",
        (
            "say:Install the release you want instead of going back a generation.",
        ),
    ),
    "update_unsigned_over_signed": (
        _O,
        "The plugin is pinned to a signing key and this release does not pass that key's check, so nothing was "
        "written.",
        (
            "say:Install a release signed by the key the plugin is pinned to; detail names it.",
        ),
    ),
    "permission_handle_unavailable": (
        _O,
        "No plugin host holds the handle this plugin's grant needs (network, credential or process), so it was not "
        "started.",
        (
            "say:Use a release of the plugin that does not ask for that permission, or wait for a Recursion release "
            "that brokers it.",
        ),
    ),
    "plugin_host_unavailable_on_this_system": (
        _O,
        "No plugin host could be started on this system, so the plugin was not loaded; the daemon runs on.",
        (
            "K6",
            "K1",
        ),
    ),
    "AMBIGUOUS_RULE": (
        _O,
        "A plugin release's capability record lists one rule twice, or two roots that differ only by case, so "
        "nothing proceeds.",
        (
            "say:Ask the plugin's publisher for a release whose capability record lists each rule once and spells "
            "each root one way.",
        ),
    ),
    "INVALID_HOST_RING": (
        _O,
        "A plugin release asks for surface ring S0, the host's own safety ring that no plugin may hold, so nothing "
        "proceeds.",
        (
            "say:Ask the plugin's publisher for a release that asks for S1, S2 or S3 only; do not install this one.",
        ),
    ),
    "INVALID_RULE": (
        _O,
        "A rule in a plugin release's capability record is outside its axis's grammar, so nothing proceeds; detail "
        "says where.",
        (
            "say:Ask the plugin's publisher for a release whose capability record keeps each rule to the grammar "
            "detail names.",
        ),
    ),
    "INVALID_TIMESTAMP": (
        _O,
        "A plugin release's capability record has an issued_at that is not a strict RFC 3339 date-time, so nothing "
        "proceeds.",
        (
            "say:Ask the plugin's publisher for a release whose capability record has a valid issued_at, such as "
            "2026-01-31T12:00:00Z.",
        ),
    ),
    "MALFORMED_RECORD": (
        _O,
        "A plugin release's capability record has a wrong type, schema, key, ID or number, so nothing proceeds; "
        "detail says where.",
        (
            "say:Ask the plugin's publisher for a release whose capability record follows "
            "csl-plugin-capabilities/v1; detail names the field.",
        ),
    ),
    "UNKNOWN_CAPABILITY": (
        _O,
        "A plugin release's capability record names a key this version of Recursion does not know, so nothing "
        "proceeds.",
        (
            "say:Install a release whose record uses only known keys, or update Recursion if a later version knows "
            "the key.",
        ),
    ),
    "hybrid_key_invalid": (
        _O,
        "A plugin trust key is not a whole Ed25519 and ML-DSA-65 key pair, so nothing was checked with it.",
        (
            "say:Use the exact key pair its publisher or witness publishes; both parts are needed.",
        ),
    ),
    "hybrid_envelope_invalid": (
        _O,
        "A hybrid signature envelope is malformed or lacks one of its two signatures, so it was refused.",
        (
            "say:Ask the publisher for an envelope that carries both the Ed25519 and the ML-DSA-65 signature.",
        ),
    ),
    "hybrid_purpose_unknown": (
        _O,
        "A hybrid signature was asked for with a purpose other than manifest, checkpoint or revocations; this is a "
        "bug.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "hybrid_backend_refused": (
        _O,
        "A signature check was asked to use a verifier outside the exact set Recursion allows; nothing was checked.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "merkle_input_invalid": (
        _O,
        "A Merkle tree input (a leaf, an index or a size) is malformed or out of range; this is a bug.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "timestamp_invalid": (
        _O,
        "A signed plugin trust record has a time that is not UTC in whole seconds (RFC 3339 with Z), so it was "
        "refused.",
        (
            "say:Ask the publisher for a record whose times are like 2026-01-31T12:00:00Z.",
        ),
    ),
    "trust_policy_invalid": (
        _O,
        "The plugin trust policy (its publishers, witnesses, quorum, maximum age or keys) is invalid, so nothing was "
        "trusted.",
        (
            "say:Check the policy against detail: the quorum is a majority of the witnesses, and no key part serves "
            "two roles.",
        ),
    ),
    "trust_clock_invalid": (
        _O,
        "The plugin trust clock is not UTC, or it went backward, so nothing was decided.",
        (
            "K43",
            "say:Keep the system clock in UTC and steady, then try again.",
        ),
    ),
    "revocations_invalid": (
        _O,
        "The signed revocation list is malformed (its profile, log, epoch or entries), so it was not used; detail "
        "says which.",
        (
            "say:Fetch the revocation list again from its publisher; do not edit it by hand.",
        ),
    ),
    "revocations_signature_invalid": (
        _O,
        "The revocation list's hybrid signature does not verify against the revoker key, so it was not used.",
        (
            "say:Fetch the list again from its publisher, and check the revoker key in the trust policy.",
        ),
    ),
    "revocations_not_fresh": (
        _O,
        "The revocation list is older than the trust policy's maximum age, or dated ahead of this clock, so it is "
        "not used.",
        (
            "K43",
            "say:Fetch a current revocation list from its publisher, then try again.",
        ),
    ),
    "revocations_rollback": (
        _O,
        "The revocation list is older than the one already held (a lower epoch or an earlier time), so it was "
        "refused.",
        (
            "say:Fetch the latest revocation list; an older list is never used again.",
        ),
    ),
    "revocations_equivocation": (
        _O,
        "The revocation list has the held list's epoch but other bytes, so it was refused: two lists were signed for "
        "one epoch.",
        (
            "say:Report both lists to their publisher, and trust neither until the publisher explains.",
        ),
    ),
    "revocations_shrank": (
        _O,
        "The newer revocation list drops an item the held list revokes, so it was refused; a revocation is never "
        "undone.",
        (
            "say:Report this to the list's publisher; a newer list keeps every item an older one revoked.",
        ),
    ),
    "revocations_missing": (
        _O,
        "No signed revocation list is held yet, so no plugin is admitted.",
        (
            "say:Load a current signed revocation list first, then try again.",
        ),
    ),
    "checkpoint_invalid": (
        _O,
        "The log checkpoint is malformed (its profile, log, size, root or cosignatures), so it was not used; detail "
        "says which.",
        (
            "say:Fetch the checkpoint again from the log; do not edit it by hand.",
        ),
    ),
    "checkpoint_signature_invalid": (
        _O,
        "A witness cosignature on the log checkpoint does not verify, so the checkpoint was refused.",
        (
            "say:Fetch the checkpoint and its cosignatures again, and check the witness keys in the trust policy.",
        ),
    ),
    "checkpoint_unknown_witness": (
        _O,
        "A cosignature on the log checkpoint is from a key the trust policy does not list as a witness, so it was "
        "refused.",
        (
            "say:Send only cosignatures from the witnesses the trust policy lists.",
        ),
    ),
    "checkpoint_duplicate_witness": (
        _O,
        "One witness cosigned the log checkpoint more than once, so it was refused; each witness counts once.",
        (
            "say:Send one cosignature per witness.",
        ),
    ),
    "checkpoint_from_future": (
        _O,
        "The log checkpoint is dated after this machine's current time, so it was refused.",
        (
            "K43",
            "say:Check the system clock, then fetch the checkpoint again.",
        ),
    ),
    "checkpoint_quorum": (
        _O,
        "Too few unrevoked witnesses cosigned the log checkpoint to reach the trust policy's quorum, so it was not "
        "used.",
        (
            "say:Wait until enough witnesses cosign the checkpoint, then fetch it again.",
        ),
    ),
    "checkpoint_rollback": (
        _O,
        "The log checkpoint is older than the held one (a smaller tree or an earlier time), so it was refused.",
        (
            "say:Fetch the latest checkpoint; an older tree head is never used again.",
        ),
    ),
    "checkpoint_inconsistent": (
        _O,
        "The log checkpoint's consistency proof does not show it extends the held tree, so it was refused.",
        (
            "say:Fetch the checkpoint with its consistency proof again; if it still does not match, report it to the "
            "log's operator.",
        ),
    ),
    "checkpoint_missing": (
        _O,
        "No witnessed log checkpoint is held yet, so no plugin is admitted.",
        (
            "say:Load a current witnessed checkpoint first, then try again.",
        ),
    ),
    "checkpoint_quorum_revoked": (
        _O,
        "Revoked witness keys leave the held checkpoint short of its quorum, so no plugin is admitted on it.",
        (
            "say:Load a newer checkpoint cosigned by enough unrevoked witnesses, then try again.",
        ),
    ),
    "manifest_publisher_unknown": (
        _O,
        "The plugin manifest names a publisher the trust policy does not list, so the plugin was not admitted.",
        (
            "say:Install only plugins from a publisher the trust policy lists.",
        ),
    ),
    "artifact_mismatch": (
        _O,
        "The plugin's bytes differ from the digest its manifest names, so they were not admitted.",
        (
            "say:Download the plugin again from its publisher; do not install these bytes.",
        ),
    ),
    "manifest_signature_invalid": (
        _O,
        "The plugin manifest's hybrid signature does not verify against its publisher's key, so it was not admitted.",
        (
            "say:Download the plugin and its signature again from its publisher; do not install this copy.",
        ),
    ),
    "inclusion_invalid": (
        _O,
        "The plugin's inclusion proof does not place it in the witnessed log, so it was not admitted.",
        (
            "say:Fetch the inclusion proof again for the current checkpoint, then try again.",
        ),
    ),
    "revoked_publisher": (
        _O,
        "The plugin's publisher key is revoked, so the plugin was not admitted.",
        (
            "say:Get a release signed by a publisher key that is not revoked.",
        ),
    ),
    "revoked_artifact": (
        _O,
        "That exact plugin artifact is revoked, so it was not admitted.",
        (
            "say:Install another release its publisher lists as active; do not install this one.",
        ),
    ),
    "agent_loaded": (
        _C,
        "The LaunchAgent is loaded, or launchctl could not say whether it is, so its plist was left in place.",
        (
            "say:If detail names a bootout target, run launchctl bootout with that target, then uninstall again.",
            "say:Otherwise see whether it is loaded with launchctl print gui/$(id -u)/recursiond (the default "
            "label).",
        ),
    ),
    "plist_differs": (
        _C,
        "The installed LaunchAgent plist differs from what this version writes; it was left as it is.",
        (
            "K4",
        ),
    ),
    "plist_untrusted": (
        _C,
        "The installed LaunchAgent plist is another user's, or group or world can write it; nothing was made.",
        (
            "K15",
            "K4",
        ),
    ),
    "plist_missing": (
        _C,
        "No Recursion LaunchAgent plist is installed, so there is nothing to upgrade.",
        (
            "K3",
        ),
    ),
    "plist_state_elsewhere": (
        _C,
        "The installed LaunchAgent plist keeps state in another folder than this command would use, or does not "
        "say where; nothing was made.",
        (
            "say:Read the plist named in detail with plutil -p and note its XDG_STATE_HOME.",
            "say:If it names a folder, run the command with that same XDG_STATE_HOME.",
        ),
    ),
    "plist_not_ours": (
        _C,
        "The LaunchAgent plist at that path does not carry Recursion's installer marker, so it was left in place.",
        (
            "say:Read the plist named in detail with plutil -p to see what it starts.",
            "say:Remove it yourself only if you know it is not needed.",
        ),
    ),
    "label_invalid": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "plist": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "uid": (
        _O,
        "An internal argument check failed; this is a bug or a damaged install.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    "verdict_unknown": (
        _O,
        "A clean-room Day-1 check recorded a verdict other than PASS, FAIL, NOT_RUN or NOT_APPLICABLE, so the "
        "harness recorded it as a FAIL.",
        (
            "say:Find the check id in evidence.md in the --out folder, then read the runs before its check line in "
            "steps.jsonl.",
            "say:Report the check id and its code with steps.jsonl; this is a bug in the clean-room harness.",
        ),
    ),
    "not_applicable_unlisted": (
        _O,
        "A clean-room Day-1 check said NOT_APPLICABLE where PLATFORM_CAPS lists no such code for this platform, so "
        "it was recorded as a FAIL.",
        (
            "say:Find the check id in evidence.md in the --out folder, then read the runs before its check line in "
            "steps.jsonl.",
            "say:A check may skip only where PLATFORM_CAPS in daemon/evidence_cleanroom_day1.py lists its id, "
            "platform and code; report the check id and platform with steps.jsonl.",
        ),
    ),
    "code_not_a_snake_word": (
        _O,
        "A clean-room Day-1 check recorded a code that is not lower-case letters, digits and underscores (64 at "
        "most), so it was recorded as a FAIL.",
        (
            "say:Find the check id in evidence.md in the --out folder, then read the runs before its check line in "
            "steps.jsonl.",
            "say:Report the check id with steps.jsonl; this is a bug in the clean-room harness.",
        ),
    ),
    "unparsed": (
        _O,
        "A clean-room Day-1 socket call printed no JSON object, so the harness had no answer to read; rc is the "
        "exit status of that call.",
        (
            "say:Read the socket call's run in steps.jsonl in the --out folder (its exit and output tail), then "
            "daemon.log beside it.",
            "say:Report the method it called and that run with steps.jsonl and daemon.log.",
        ),
    ),
    "receipt_refused": (
        _O,
        "The clean-room Day-1 receipt does not fit its schema (day1_cleanroom_receipt.v1), so receipt.json was not "
        "written and the run is red.",
        (
            "say:Read steps.jsonl in the --out folder; it is written before the receipt is checked.",
            "say:Report the code with steps.jsonl and the commit the harness ran from; the harness and its schema "
            "disagree, which is a bug.",
        ),
    ),
    "code_unknown": (
        _C,
        "explain does not know that code.",
        (
            "say:Check the spelling against the answer; a code is words joined by underscores.",
        ),
    ),
    # The Control MCP stdio server (python -m recursion_core.control.mcp), one JSON line on its stderr each.
    "usage": (
        _C,
        "The Control MCP server takes no arguments; it was given some, so it did not start.",
        (
            "say:Remove the arguments from the MCP client's entry for this server and let the client start it "
            "again.",
        ),
    ),
    "socket_check_failed": (
        _C,
        "The Control MCP server did not start: the daemon's control socket failed a check (reason names which); "
        "no client request was forwarded.",
        (
            "K2",
            "K1",
            "say:When reason is daemon_unreachable, start the daemon and let the MCP client start the server "
            "again; when reason is platform_unsupported, this host has no Unix control socket; any other reason "
            "names the socket or its folder that did not pass.",
        ),
    ),
    "internal_error": (
        _O,
        "The Control MCP server stopped on an unexpected error while serving; detail names it.",
        (
            "K1",
            "say:Report the code and its detail together with the doctor output.",
        ),
    ),
    # Control MCP harness extensions: Code-Mode, plugin MCP tools, and external MCP client bridge.
    "codemode_refused": (
        _C,
        "The Code-Mode cell was refused by the lint, capability grant, step, payload, or deadline guard; nothing ran "
        "past the boundary.",
        (
            "say:Check the refused code in the answer and keep the cell within the allowed Python subset, explicit "
            "non-S0 grants, and step/deadline bounds.",
        ),
    ),
    "reserved_capability": (
        _O,
        "A host tool or plugin declared or requested a tier-S0 host-only capability name; it was refused.",
        (
            "say:Drop host-reserved capability names from the declaration or grant and try again.",
        ),
    ),
    "plugin_refused": (
        _C,
        "The plugin tool call was refused by capability admission, live permission, breaker, health, or approval "
        "checks; nothing ran.",
        (
            "say:Read reason in the answer to see which security gate refused the call, then satisfy that gate.",
            "K1",
        ),
    ),
    "plugin_error": (
        _O,
        "The plugin tool handler raised an error or returned non-JSON output.",
        (
            "K6",
            "say:Inspect the plugin error detail and verify the plugin returns plain JSON values.",
        ),
    ),
    "plugin_fatal_exit": (
        _O,
        "A plugin tool raised a process-exit or interrupt signal inside the daemon; the call was contained without "
        "stopping the daemon.",
        (
            "K6",
            "K28",
            "say:Inspect or remove the misbehaving plugin before restarting the daemon.",
        ),
    ),
    "plugin_permission_revoked": (
        _C,
        "The plugin is no longer active or no longer holds the live permission required for this tool; nothing ran.",
        (
            "K1",
            "say:Check the plugin's current status and grants before calling its tools again.",
        ),
    ),
    "tool_not_granted": (
        _C,
        "That plugin tool is not admitted on this daemon, so it was refused by default.",
        (
            "K1",
            "say:Verify the plugin is loaded with the required grant and that the tool name matches tools/list.",
        ),
    ),
    "approval_gate_unconfigured": (
        _O,
        "This plugin tool requires an operator approval gate, and none is configured on this runtime; nothing ran.",
        (
            "K1",
            "say:Run the tool on a daemon composition with an active ApprovalGate before retrying.",
        ),
    ),
    "effect_plugin_mismatch": (
        _O,
        "The approval effect names a different plugin than the tool being called; nothing ran.",
        (
            "say:Request a fresh approval whose effect names the exact plugin that owns the tool.",
        ),
    ),
    "effect_kind_mismatch": (
        _O,
        "The approval effect kind does not match the effect kind required by this tool; nothing ran.",
        (
            "say:Request a fresh approval with the tool's declared effect kind.",
        ),
    ),
    "effect_arguments_mismatch": (
        _O,
        "The approval effect payload does not cryptographically match the tool name and canonical arguments presented; "
        "nothing ran.",
        (
            "say:Request a fresh approval bound to the exact tool name and canonical arguments_sha256.",
        ),
    ),
    "result_too_large": (
        _C,
        "The plugin tool's JSON result exceeded the response size bound and was refused.",
        (
            "say:Narrow the tool arguments or filter the output inside the plugin so the result fits the limit.",
        ),
    ),
    "mcp_client_refused": (
        _C,
        "The external MCP server call was refused by the server allowlist, tool allowlist, or safe-transport policy; "
        "nothing was sent.",
        (
            "say:Add the server via an owner-only mcp-extensions.json entry using an absolute non-shell stdio "
            "command, and call only allowlisted tools.",
        ),
    ),
    "mcp_client_error": (
        _O,
        "The external MCP client session failed to connect, negotiate, or answer within its deadline.",
        (
            "K6",
            "say:Check that the allowlisted external MCP server binary starts cleanly and speaks MCP over stdio.",
        ),
    ),
    "mcp_server_error": (
        _C,
        "The allowlisted external MCP server returned a JSON-RPC error for the requested tool call.",
        (
            "say:Read error and detail in the answer and check the external MCP server's tool arguments.",
        ),
    ),
}

# Codes the scan cannot see as a constructor's first argument, and the file that spells each.
INDIRECT = {
    "manifest_credential_refs": "plugin_security/manifest.py",
    "manifest_install_scripts": "plugin_security/manifest.py",
    "manifest_network_destinations": "plugin_security/manifest.py",
    "config_home_elsewhere": "control/commands/setup.py",
    "state_home_elsewhere": "control/commands/setup.py",
    "breaker_connection_unrepresentable": "daemon/control_adapter.py",
    "breaker_model_unrepresentable": "daemon/control_adapter.py",
    "signature_invalid": "plugin_security/manifest.py",
    "signer_not_on_trusted_list": "plugin_security/manifest.py",
    "signer_key_revoked": "plugin_security/manifest.py",
    "signer_key_id_collision": "plugin_security/manifest.py",
    "host_gil_enabled": "plugin_security/host_channel.py",
    "host_start_refused": "plugin_security/host_channel.py",
    "plugin_wall_unproven": "plugin_security/host_channel.py",
    # stores.open_store builds it from the store's prefix; Authority raises it again from the tuple it spells.
    "ledger_missing": "plugin_security/authority.py",
}

# Codes an open pull request adds; their rows stand before the code does.
PENDING = {
    "GIL_REENABLED_FAULT": "W4c-1 daemon/runtime_policy.py",
    "store_sqlite_wal_bug": "#718 events/db.py",
    "generation_exists": "#636 plugin_security/install.py",
    "generation_missing": "#636 plugin_security/install.py",
    "generation_unreadable": "#636 plugin_security/install.py",
    "grant_flag": "#636 plugin_security/install.py",
    "install_busy": "#636 plugin_security/install.py",
    "install_unreadable": "#636 plugin_security/install.py",
    "plugin_already_disabled": "#636 plugin_security/install.py",
    "plugin_id_reserved": "#636 plugin_security/install.py",
    "plugin_not_disabled": "#636 plugin_security/install.py",
    "plugin_not_in_registry": "#636 plugin_security/install.py",
    "plugin_not_installed": "#636 plugin_security/install.py",
    "release_artifact_digest_mismatch": "#636 plugin_security/install.py",
    "release_label": "#636 plugin_security/install.py",
    "release_manifest_digest_mismatch": "#636 plugin_security/install.py",
    "release_not_active": "#636 plugin_security/install.py",
    "release_not_in_registry": "#636 plugin_security/install.py",
    "release_plugin_id_mismatch": "#636 plugin_security/install.py",
    "release_version": "#636 plugin_security/install.py",
    "release_withdrawn": "#636 plugin_security/install.py",
    "rollback_unavailable": "#636 plugin_security/install.py",
    "update_unsigned_over_signed": "#636 plugin_security/install.py",
    "permission_handle_unavailable": "S6-B plugin_security/loader.py",
    "plugin_host_unavailable_on_this_system": "S6-B daemon/plugins.py",
}

NEW = frozenset({"code_unknown"})

_APPROVAL_REASON = ("already_consumed", "approval_mismatch", "binding_mismatch", "cwd", "digest_form", "display",
                    "duplicate_key", "effect", "input_not_an_object", "integer_out_of_range", "line_too_long",
                    "lone_surrogate", "not_a_call", "not_a_json_value", "not_a_number", "not_approved",
                    "not_normalised", "nothing_to_change", "number_out_of_range", "resolved", "source", "store_busy",
                    "target", "timeout", "timestamp", "too_deep", "too_many_lines", "tool")
_WRAPPER_PIN_CAUSE = ("install_root_not_absolute", "launcher_outside_root", "package_link_dangling",
                      "package_link_outside_root", "package_manifest_empty", "requirements_malformed",
                      "route_full_access_malformed", "wrapper_file_too_large", "wrapper_install_missing",
                      "wrapper_launcher_missing", "wrapper_package_not_a_file", "wrapper_path_escapes",
                      "wrapper_path_unsafe",
                      "wrapper_pin_malformed", "wrapper_pin_mismatch", "wrapper_pin_missing",
                      "wrapper_pin_not_applicable", "wrapper_tree_too_deep", "wrapper_tree_too_large",
                      "wrapper_tree_unreadable", "wrapper_version_malformed")
# Tokens the scan finds that are never a top-level code of an answer, with the reason.
EXCLUDED = {
    **{code: "success" for code in ("ok", "started", "stopped")},
    **{code: "request_detail" for code in ("incomplete_request", "not_json", "request_shape", "trailing_data")},
    **{code: "open_guard" for code in ("aliased", "denied", "not_followed", "outside", "posix", "unreadable")},
    **{code: "approval_reason" for code in _APPROVAL_REASON},
    **{code: "wrapper_pin_cause" for code in _WRAPPER_PIN_CAUSE},
    "eof": "engine_stream",
}


def most_specific(answer) -> str | None:
    """The code that says most: ``start_error.code`` under ``start_failed`` (the daemon facade adds it), and
    ``platform_unsupported`` under ``control_api_unavailable`` (control/client.py); else the answer's own code.
    A ``start_error.code`` that is not a string is passed over, so the answer's own code is explained."""
    if type(answer) is not dict or type(answer.get("code")) is not str:
        return None
    code, inner = answer["code"], _inner(answer)
    if code == "start_failed" and _text(inner.get("code")) in CATALOGUE:
        return inner["code"]
    if code == "control_api_unavailable" and answer.get("detail") == "platform_unsupported":
        return "platform_unsupported"
    return code


def _inner(answer) -> dict:
    inner = answer.get("start_error")
    return inner if type(inner) is dict else {}


def _text(value) -> str | None:
    """``value`` when it is a string, else None. An answer read from stdin may hold any JSON value in any field,
    and a list or an object cannot be looked up in a table or an allow-list; such a value fills nothing."""
    return value if type(value) is str else None


def _values(answer) -> dict:
    run = answer.get("run") if type(answer.get("run")) is dict else {}
    inner = _inner(answer)
    run_id = answer.get("run_id", run.get("run_id"))
    engine = _text(answer.get("engine", run.get("engine")))
    if engine not in _ENGINES:
        engine = _text(inner.get("detail") if inner.get("code") == "route_not_configured" else answer.get("detail"))
    out = {}
    if type(run_id) is str and _RUN_ID.fullmatch(run_id):
        out["RUN_ID"] = run_id
    if _text(answer.get("action")) in _ACTIONS:
        out["ACTION"] = answer["action"]
    if engine in _ENGINES:
        out["ENGINE"] = engine
    return out


def _fill(text: str, values: dict) -> str:
    for name, value in values.items():  # only allow-listed values; THE_PATH is never one
        text = re.sub(r"\b%s\b" % name, lambda _match, value=value: value, text)
    return text


def lookup(code, answer=None) -> dict | None:
    """The row for ``code`` as shown: placeholders filled from ``answer`` where an allow-list admits the value."""
    row = CATALOGUE.get(code) if type(code) is str else None
    if row is None:
        return None
    audience, summary, steps = row
    values = _values(answer) if type(answer) is dict else {}
    shown = [_fill(_K[step] if step in _K else step[len("say:"):], values) for step in steps]
    return {"code": code, "summary": _fill(summary, values), "next_steps": shown, "audience_hint": audience}


def safe(text, limit=_DETAIL_MAX) -> str:
    """Printable ASCII only, every other character escaped, so a value can never drive the terminal."""
    shown = "".join(ch if " " <= ch <= "~" else json.dumps(ch, ensure_ascii=True)[1:-1] for ch in str(text))
    return shown if limit is None else shown[:limit]


def color_wanted(stream, environ) -> bool:
    try:
        tty = bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False
    return tty and "NO_COLOR" not in environ and environ.get("TERM", "") not in ("", "dumb")


_STRUCT_DEPTH_MAX = 32


def _shown(value) -> str:
    return value if type(value) is str else json.dumps(value, sort_keys=True, ensure_ascii=True, default=str)


def _render_mapping(mapping: dict, indent: int, *, skip=(), top_level: bool = False, depth: int = 0) -> list[str]:
    lines: list[str] = []
    pad = " " * indent
    scalar_limit = _DETAIL_MAX if top_level else None
    for key, value in sorted(mapping.items(), key=lambda pair: str(pair[0])):
        if key in skip:
            continue
        label = safe(key, 64)
        if type(value) is dict:
            if not value:
                lines.append(f"{pad}{label}: {{}}")
            elif depth >= _STRUCT_DEPTH_MAX:
                lines.append(f"{pad}{label}: {safe(_shown(value), None)}")
            else:
                lines.append(f"{pad}{label}:")
                lines.extend(_render_mapping(value, indent + 2, depth=depth + 1))
        elif type(value) is list:
            if not value:
                lines.append(f"{pad}{label}: []")
            elif depth >= _STRUCT_DEPTH_MAX:
                lines.append(f"{pad}{label}: {safe(_shown(value), None)}")
            else:
                lines.append(f"{pad}{label}:")
                lines.extend(_render_list(value, indent + 2, depth=depth + 1))
        else:
            lines.append(f"{pad}{label}: {safe(_shown(value), scalar_limit)}")
    return lines


def _render_list(items: list, indent: int, *, depth: int = 0) -> list[str]:
    lines: list[str] = []
    pad = " " * indent
    for item in items:
        if type(item) is dict:
            if not item:
                lines.append(f"{pad}- {{}}")
            elif depth >= _STRUCT_DEPTH_MAX:
                lines.append(f"{pad}- {safe(_shown(item), None)}")
            else:
                pairs = sorted(item.items(), key=lambda pair: str(pair[0]))
                first_key, first_val = pairs[0]
                first_label = safe(first_key, 64)
                if type(first_val) is dict and first_val:
                    lines.append(f"{pad}- {first_label}:")
                    lines.extend(_render_mapping(first_val, indent + 4, depth=depth + 1))
                elif type(first_val) is list and first_val:
                    lines.append(f"{pad}- {first_label}:")
                    lines.extend(_render_list(first_val, indent + 4, depth=depth + 1))
                elif type(first_val) is dict:
                    lines.append(f"{pad}- {first_label}: {{}}")
                elif type(first_val) is list:
                    lines.append(f"{pad}- {first_label}: []")
                else:
                    lines.append(f"{pad}- {first_label}: {safe(_shown(first_val), None)}")
                for rest_key, rest_val in pairs[1:]:
                    lines.extend(_render_mapping({rest_key: rest_val}, indent + 2, depth=depth))
        elif type(item) is list:
            if not item:
                lines.append(f"{pad}- []")
            elif depth >= _STRUCT_DEPTH_MAX:
                lines.append(f"{pad}- {safe(_shown(item), None)}")
            else:
                lines.append(f"{pad}-")
                lines.extend(_render_list(item, indent + 2, depth=depth + 1))
        else:
            lines.append(f"{pad}- {safe(_shown(item), None)}")
    return lines


def render_answer(answer, *, color: bool = False) -> str:
    """One answer, for a person. A producer's own recovery (control/operator_reads.py ``errors``) comes first."""
    if type(answer) is not dict:
        return safe(answer) + "\n"
    if "checks" in answer and "code" not in answer:  # a doctor report
        return _render_doctor(answer)
    top, code = answer.get("code"), most_specific(answer)
    paint = (lambda sgr, text: sgr + text + _SGR_OFF) if color else (lambda sgr, text: text)
    if type(top) is not str or top in SUCCESS:
        lines = [paint(_SGR_GREEN, "OK") + ": " + safe(top, 64)] if type(top) is str else ["Answer:"]
        lines += _render_mapping(answer, 2, skip=("code",), top_level=True)
        return "\n".join(lines) + "\n"
    label = paint(_SGR_YELLOW, "Pending") if top == "pending" else paint(_SGR_RED, "Refused")
    lines = [f"{label}: {safe(top, 64)}" + (f" ({safe(code, 64)})" if code != top else "")]
    errors = answer.get("errors")
    own = errors[0] if type(errors) is list and errors and type(errors[0]) is dict else None
    if own is not None and type(own.get("message")) is str and type(own.get("recovery")) is str:
        hint = {"summary": own["message"], "next_steps": [own["recovery"]], "audience_hint": OPERATOR}
    else:
        hint = lookup(code, answer)
    if hint is None:
        lines.append("  No recovery is recorded for this code; run: recursiond explain " + safe(code, 64))
    else:
        lines.append("  What happened: " + safe(hint["summary"]))
    detail = _inner(answer).get("detail") if top == "start_failed" and code != top else answer.get("detail")
    if detail not in (None, ""):
        lines.append("  Detail: " + safe(_shown(detail)))
    if hint is not None:
        lines.append("  Try:")
        lines += [f"    {number}. {safe(step)}" for number, step in enumerate(hint["next_steps"], 1)]
        lines += ["    " + note for name, note in _NOTES.items() if any(name in step for step in hint["next_steps"])]
        lines.append("  For: " + hint["audience_hint"])
    return "\n".join(lines) + "\n"


def _render_report(report) -> str:
    lines = []
    for check in report.get("checks") or []:
        if type(check) is dict:
            lines.append(f"{safe(check.get('id'), 64)}: {safe(check.get('state'), 16)}  {safe(check.get('detail'))}")
            if type(check.get("fix")) is str and check["fix"]:
                lines.append("  next: " + safe(check["fix"]))
    return "\n".join(lines) + ("\n" if lines else "")


def _render_doctor(report) -> str:
    """A doctor report for a person. A check's line names its ``subject`` when it has one, as ``doctor.text``
    does (``adapter.telemetry`` has one row per adapter). A ``remediation`` the command was asked for
    (``--show-remediation``) follows the checks whole: no value is cut, and every key and value is escaped.
    A ``checks`` value that is not a list adds no check line."""
    lines = []
    checks = report.get("checks")
    for check in checks if type(checks) is list else []:
        if type(check) is dict:
            shown = _render_report({"checks": [check]}).splitlines()
            subject = check.get("subject")
            if type(subject) is str and subject:
                head = safe(check.get("id"), 64)
                shown[0] = f"{head} ({safe(subject)})" + shown[0][len(head):]
            lines += shown
    remediation = report.get("remediation")
    if remediation not in (None, "", {}, []):
        lines += _render_mapping({"remediation": remediation}, 0)
    return "\n".join(lines) + ("\n" if lines else "")


def render_output(text: str, *, color: bool = False) -> str:
    """Every line a command printed: a JSON object line is rendered; any other line is kept, escaped."""
    out = []
    for line in text.splitlines():
        parsed = None
        if line.startswith("{"):
            try:
                parsed = json.loads(line)
            except (ValueError, RecursionError):
                parsed = None
        out.append(render_answer(parsed, color=color).rstrip("\n") if type(parsed) is dict else safe(line, None))
    return "\n".join(out) + ("\n" if out else "")


def _last_object(raw: str):
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                parsed = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if type(parsed) is dict:
                return parsed
    return None


def explain_command(code, stdin, out, *, human: bool, environ) -> int:
    """``recursiond explain CODE | -``: one JSON object (default) or text (``--human``). 0 known, 1 otherwise."""
    color = bool(human) and color_wanted(out, environ)
    answer = None
    if code == "-":
        raw = stdin.read(STDIN_MAX + 1)
        if len(raw) > STDIN_MAX:
            return _emit(out, {"code": "request_invalid", "detail": f"stdin is over {STDIN_MAX} characters"},
                         human, color)
        answer = _last_object(raw)
        if answer is None:
            return _emit(out, {"code": "request_invalid", "detail": "stdin holds no JSON object line"}, human, color)
        code = most_specific(answer)
    if type(code) is not str or not _CODE_SHAPE.fullmatch(code):
        return _emit(out, {"code": "request_invalid", "detail": "code"}, human, color)
    if code in SUCCESS:
        if human:
            out.write(render_answer(answer if answer is not None else {"code": code}, color=color))
            return 0
        out.write(json.dumps({"audience_hint": CONSUMER, "code": "ok", "explained": code, "next_steps": [],
                              "summary": "The answer is not a refusal; there is nothing to recover."},
                             sort_keys=True) + "\n")
        return 0
    hint = lookup(code, answer)
    if hint is None:
        return _emit(out, {"code": "code_unknown", "detail": code}, human, color)
    if human:
        out.write(render_answer(answer if answer is not None else {"code": code}, color=color))
        return 0
    out.write(json.dumps({"audience_hint": hint["audience_hint"], "code": "ok", "explained": code,
                          "next_steps": hint["next_steps"], "summary": hint["summary"]}, sort_keys=True) + "\n")
    return 0


def _emit(out, answer, human, color) -> int:
    out.write(render_answer(answer, color=color) if human else json.dumps(answer, sort_keys=True) + "\n")
    return 1
