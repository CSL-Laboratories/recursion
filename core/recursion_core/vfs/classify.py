"""Where one plan runs: the deterministic escalation truth table.

``classify(plan)`` returns ``(destination, reason)`` with ``destination`` one of ``DESTINATIONS``. A plan
is a ``dict`` with exactly the keys of ``PLAN_FIELDS``, each of its exact type (``bool`` for a flag, never
``1``; ``int`` for a count, never ``True``). The first rule that applies wins:

    rule  when                                                   destination  reason
    R1    the plan is not exactly the closed schema              REFUSE       malformed
    R2    verb is not a known verb                               REFUSE       unknown_verb
    R3    privileged                                             REFUSE       privileged
    R4    escape (a host path outside the mount, a way out)      REFUSE       escape
    R5    network == "unapproved"                                REFUSE       network_unapproved
    R6    verb == "host_write" (writes go through publish)       REFUSE       host_write_needs_publish
    R7    memory_mib > 4096 (over the remote cap)                REFUSE       over_remote_cap
    R8    needs_gpu                                              REMOTE_HAND  needs_gpu
    R9    memory_mib > 512 (over the local cap)                  REMOTE_HAND  over_local_cap
    R10   native_code                                            OS_SANDBOX   native_code
    R11   executable == "unknown"                                OS_SANDBOX   unknown_executable
    R12   network == "approved"                                  OS_SANDBOX   approved_network
    R13   executable == "known" (a declared host tool)           OS_SANDBOX   host_tool
    R14   executable == "wasm" (a declared WASM module)          OS_SANDBOX   wasm_module
    R15   verb == "run" with no executable                       REFUSE       run_without_executable
    R16   a fast-path verb over 1 MiB or 32,768 files            OS_SANDBOX   over_fast_path_budget
    R17   a fast-path verb: ls cat stat glob search apply_patch  IN_PROCESS   bounded_vfs_verb

Every plan the schema admits meets one of R2 to R17, so the table has no gap; the last line of
``classify`` is never reached and refuses if it were. Native code and any executable never reach
``IN_PROCESS``: R10 to R14 come first. ``IN_PROCESS`` is a trusted, bounded fast path, not a sandbox.
"""

from __future__ import annotations

REFUSE = "REFUSE"
REMOTE_HAND = "REMOTE_HAND"
OS_SANDBOX = "OS_SANDBOX"
IN_PROCESS = "IN_PROCESS"
DESTINATIONS = (REFUSE, REMOTE_HAND, OS_SANDBOX, IN_PROCESS)

LOCAL_CAP_MIB = 512
REMOTE_CAP_MIB = 4096
FAST_PATH_MAX_BYTES = 1024 * 1024
FAST_PATH_MAX_FILES = 32768
FAST_PATH_VERBS = frozenset({"ls", "cat", "stat", "glob", "search", "apply_patch"})
VERBS = FAST_PATH_VERBS | {"run", "host_write"}
EXECUTABLES = ("none", "known", "wasm", "unknown")
NETWORKS = ("none", "approved", "unapproved")
MAX_INT = 1 << 62
MISSING = "<missing>"
ROW_LABELS = ("id", "destination", "reason")

PLAN_FIELDS = {
    "verb": str,
    "executable": str,
    "native_code": bool,
    "needs_gpu": bool,
    "memory_mib": int,
    "network": str,
    "privileged": bool,
    "escape": bool,
    "scan_bytes": int,
    "files": int,
}


def malformed(plan) -> str:
    """Why ``plan`` is not exactly the closed schema, or ``""`` when it is."""
    if type(plan) is not dict:
        return "a plan is a dict"
    if any(type(key) is not str for key in plan):
        return "a plan has str keys"
    if set(plan) != set(PLAN_FIELDS):
        return "a plan has exactly the keys %s" % ", ".join(sorted(PLAN_FIELDS))
    for key, kind in PLAN_FIELDS.items():
        if type(plan[key]) is not kind:
            return "%s is a %s" % (key, kind.__name__)
        if kind is int and not 0 <= plan[key] <= MAX_INT:
            return "%s is a non-negative int" % key
    if plan["executable"] not in EXECUTABLES:
        return "executable is one of %s" % ", ".join(EXECUTABLES)
    if plan["network"] not in NETWORKS:
        return "network is one of %s" % ", ".join(NETWORKS)
    return ""


def classify(plan) -> tuple:
    """``(destination, reason)`` for one plan; the first rule of the table that applies wins."""
    if malformed(plan):
        return REFUSE, "malformed"
    verb = plan["verb"]
    if verb not in VERBS:
        return REFUSE, "unknown_verb"
    if plan["privileged"]:
        return REFUSE, "privileged"
    if plan["escape"]:
        return REFUSE, "escape"
    if plan["network"] == "unapproved":
        return REFUSE, "network_unapproved"
    if verb == "host_write":
        return REFUSE, "host_write_needs_publish"
    if plan["memory_mib"] > REMOTE_CAP_MIB:
        return REFUSE, "over_remote_cap"
    if plan["needs_gpu"]:
        return REMOTE_HAND, "needs_gpu"
    if plan["memory_mib"] > LOCAL_CAP_MIB:
        return REMOTE_HAND, "over_local_cap"
    if plan["native_code"]:
        return OS_SANDBOX, "native_code"
    if plan["executable"] == "unknown":
        return OS_SANDBOX, "unknown_executable"
    if plan["network"] == "approved":
        return OS_SANDBOX, "approved_network"
    if plan["executable"] == "known":
        return OS_SANDBOX, "host_tool"
    if plan["executable"] == "wasm":
        return OS_SANDBOX, "wasm_module"
    if verb == "run":
        return REFUSE, "run_without_executable"
    if verb in FAST_PATH_VERBS:
        if plan["scan_bytes"] > FAST_PATH_MAX_BYTES or plan["files"] > FAST_PATH_MAX_FILES:
            return OS_SANDBOX, "over_fast_path_budget"
        return IN_PROCESS, "bounded_vfs_verb"
    return REFUSE, "no_rule"


def plan_from_row(row) -> dict:
    """A plan from one CSV row of strings. A value that does not parse is kept as given, so the plan is
    malformed and ``classify`` refuses it. ``<missing>`` leaves the key out; any other non-empty column
    (``extra``) adds a key the schema does not know."""
    plan = {}
    for key, kind in PLAN_FIELDS.items():
        if key not in row:
            continue
        raw = row[key]
        if raw == MISSING:
            continue
        if type(raw) is not str:
            plan[key] = raw
            continue
        if kind is bool:
            plan[key] = {"true": True, "false": False}.get(raw, raw)
        elif kind is int:
            try:
                plan[key] = int(raw) if raw.isascii() and raw.isdigit() else raw
            except ValueError:
                plan[key] = raw
        else:
            plan[key] = raw
    for key in row:
        if key not in PLAN_FIELDS and key not in ROW_LABELS and row[key] != "":
            plan[key] = row[key]
    return plan
