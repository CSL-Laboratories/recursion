"""Process snapshots and identity checks for the cross-OS registry."""

import copy


def immutable_members(members):
    for pair in members:
        if (type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int or type(pair[1]) is not str):
            return False
    return True


def copy_members(snapshot):
    """The caller already owns the outer list. Exact PID and creation-time pairs need no further copy."""
    return snapshot if immutable_members(snapshot) else copy.deepcopy(snapshot)


def reserve_cgroups(tree, records, metadata):
    """Reserve live owners before legacy duplicates, preserving registry order within each pass."""
    later = []
    for rec in records:
        rid = rec["run_id"]
        meta = metadata.get(rid) or {}
        cg = rec.get("cgroup") or meta.get("cgroup")
        if not isinstance(cg, str) or not cg:
            continue
        obs = meta.get("observed")
        if rec.get("state") in ("starting", "running", "stop_pending") and not (
                isinstance(obs, dict) and obs.get("state") in ("terminated", "lost_reboot")):
            tree.reserve_cgroup_owner(cg, rid)
        else:
            later.append((cg, rid))
    for cg, rid in later:
        tree.reserve_cgroup_owner(cg, rid)
    for rid, meta in metadata.items():
        if isinstance(meta.get("cgroup"), str) and meta["cgroup"]:
            tree.reserve_cgroup_owner(meta["cgroup"], rid)


def adopt_win32(proc, tracked_run, run_id, cgroup, pid, create_time, member_pids, clean_shutdown, job_name, on_exit):
    reopened_job = proc.open_win32_job(job_name)
    if reopened_job is not None:
        active = proc.win32_job_active_processes(reopened_job)
        if active is None or active == 0:
            proc.close_win32_job(reopened_job)
            return None, active is not None
        leader_h = proc.win32_open_verified_job_leader(pid, create_time, reopened_job)
        handles = [leader_h] if leader_h is not None else []
        return tracked_run(
            run_id=run_id, cgroup=cgroup, job_handle=reopened_job, job_name=job_name,
            adopted_win32_handles=handles, adopted_leader_handle=leader_h,
            crash_unverified_tree=False, create_time=create_time, on_exit=on_exit,
        ), False
    if clean_shutdown and not member_pids:
        return None, True
    seeds: list[tuple[int, str]] = [(pid, create_time)]
    for mpid, mct in member_pids or ():
        if type(mpid) is int and mpid > 0 and isinstance(mct, str) and mct:
            seeds.append((mpid, mct))
    verified, _all_seeds_gone = proc.win32_open_verified_tree_handles(seeds)
    if not verified:
        return None, False
    handles = [h for _p, h, _ct in verified]
    leader_h = next((h for p, h, _ct in verified if p == pid), None)
    return tracked_run(
        run_id=run_id, cgroup=cgroup, job_handle=None,
        adopted_win32_handles=handles, adopted_leader_handle=leader_h,
        crash_unverified_tree=True, create_time=create_time, on_exit=on_exit,
    ), False


def adopt_posix(proc, tracked_run, os, sys, run_id, cgroup, pid, create_time, pgid, member_pids, on_exit):
    parsed_linux = proc.parse_linux_create_time(create_time)
    if parsed_linux is not None:
        cur_boot = proc.linux_boot_id()
        if cur_boot is not None and parsed_linux[0] != cur_boot:
            return None, True  # Kernel boot_id changed: host rebooted, run is provably gone!
    non_leader = tuple((m, c) for m, c in (member_pids or ())
                       if type(m) is int and m > 0 and m != pid and isinstance(c, str) and c)

    def adopted():
        return tracked_run(run_id=run_id, cgroup=cgroup, pgid=pid, create_time=create_time,
                           adopted_posix=True, adopted_posix_members=non_leader, on_exit=on_exit)

    actual_ct = proc.read_process_create_time(pid)
    if actual_ct == create_time:
        try:
            actual_pgid: int | None = os.getpgid(pid)
        except OSError:
            actual_pgid = None
        if (actual_pgid == pid and (pgid is None or pgid == pid)
                and (not hasattr(os, "getpgrp") or actual_pgid != os.getpgrp())):
            return adopted(), False
        if actual_pgid is not None:
            return None, False
    # Leader gone (or exited between create_time and getpgid): check verified descendants or zombie leader.
    if (actual_ct is None or actual_ct == create_time) and (pgid is None or pgid == pid):
        members = non_leader or None
        if proc.linux_pgroup_has_verified_descendant(pid, create_time, member_pids=members):
            return adopted(), False
        if sys.platform == "darwin" and proc.darwin_pgroup_has_verified_descendant(
            pid, create_time, member_pids=members
        ):
            return adopted(), False
        if proc.read_process_zombie_create_time(pid) == create_time:
            try:
                if os.getpgid(pid) == pid:
                    return adopted(), False
            except OSError:
                pass
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return None, True  # Group genuinely empty.
        except OSError:
            return None, False
    if actual_ct is not None and actual_ct != create_time:
        return None, True  # Original process died and PID was reused by another process.
    return None, False
