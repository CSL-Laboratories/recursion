"""POSIX service planners, loaded on demand with the calling module's replaceable bindings."""


def linux_plan(persistence, host, action, exec_args, state_home):
    from recursion_core.daemon_install import unit
    from recursion_core.daemon_install.errors import InstallRefused
    from recursion_core.daemon_install.install import plan_commands

    unit = vars(persistence).get("daemon_unit", unit)
    plan_commands = vars(persistence).get("plan_commands_linux", plan_commands)
    args = persistence._plan_args(exec_args, state_home_invalid=state_home)
    try:
        commands = plan_commands(action)
        if type(state_home) is str and state_home.startswith("/") and not persistence.os.path.isabs(state_home):
            shown = unit._systemd_escaped(
                persistence._check_posix_plan_path(state_home, "state_home_invalid", "the unit's state folder")
            )
            tok = f"%h/{unit.STATE_HOME}"
            rendered = unit.render_unit(args, state_home=None).replace(
                f"Environment=XDG_STATE_HOME={tok}", f'Environment="XDG_STATE_HOME={shown}"', 1,
            ).replace(f"in {tok}/recursion.", f"in {shown}/recursion.", 1)
        else:
            rendered = unit.render_unit(args, state_home=state_home)
    except InstallRefused as exc:
        raise persistence.PersistenceRefused("request_invalid", exc.kind, exc.detail) from None
    # The Windows rendering path supplies the folder after render_unit has validated its inputs.
    if state_home and (type(state_home) is not str or not state_home.isascii()) and any(
        0xFDD0 <= ord(ch) <= 0xFDEF or ord(ch) & 0xFFFE == 0xFFFE for ch in state_home
    ):
        raise persistence.PersistenceRefused(
            "request_invalid", "state_home_invalid", "the unit's state folder holds a Unicode noncharacter"
        )
    base = f"{state_home.rstrip('/')}/recursion" if state_home else "~/.local/state/recursion"
    return persistence.ServicePlan(host.platform, host.supervisor, action, unit.UNIT_NAME, commands,
                                   "systemd_unit", rendered, base, f"{base}/{persistence.POSIX_LOCK_NAME}", host.cli_gate_status)


def darwin_plan(persistence, host, action, exec_args, uid, label, state_home, log_dir, plist):
    import plistlib
    from recursion_core.daemon_install import launchd
    from recursion_core.daemon_install.errors import InstallRefused

    launchd = vars(persistence).get("daemon_launchd", launchd)
    plistlib = vars(persistence).get("plistlib", plistlib)
    args = persistence._plan_args(exec_args, state_home=state_home, log_dir=log_dir, plist=plist)
    try:
        commands = launchd.plan_commands_darwin(action, uid, label, plist=plist)
        if any(type(v) is str and v.startswith("/") and not persistence.os.path.isabs(v) for v in (state_home, log_dir)):
            launchd._check_xml(state_home, "state_home", "XDG_STATE_HOME")
            launchd._check_xml(log_dir, "log_dir", "the log folder")
            state = None if state_home is None else persistence._check_posix_plan_path(state_home, "state_home", "XDG_STATE_HOME")
            logs = None if log_dir is None else persistence._check_posix_plan_path(log_dir, "log_dir", "the log folder")
            doc = plistlib.loads(launchd.render_plist(args, label, state_home=None, log_dir=None))
            if state is not None:
                doc["EnvironmentVariables"]["XDG_STATE_HOME"] = state
            if logs is not None:
                doc["StandardOutPath"], doc["StandardErrorPath"] = f"{logs}/daemon.log", f"{logs}/daemon.err.log"
            blob = plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=False)
        else:
            blob = launchd.render_plist(args, label, state_home=state_home, log_dir=log_dir)
    except InstallRefused as exc:
        raise persistence.PersistenceRefused("request_invalid", exc.kind, exc.detail) from None
    base = f"{state_home.rstrip('/')}/recursion" if state_home else "~/.local/state/recursion"
    return persistence.ServicePlan(host.platform, host.supervisor, action, f"{label}.plist", commands, "launchd_plist",
                                   blob.decode("utf-8"), base, f"{base}/{persistence.POSIX_LOCK_NAME}", host.cli_gate_status)
