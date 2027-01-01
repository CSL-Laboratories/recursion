"""ControlAPI Stop decisions, cgroup proof and write-back against the observed generation."""

from __future__ import annotations

from recursion_core.control import api


def carry_stop(control: api.ControlAPI, stop: dict | None, source: dict, dest: dict) -> dict:
    """Copy ``stop`` onto ``dest``. ``requested`` is true only for the cgroup identity it was sent to."""
    if isinstance(stop, dict):
        carried = dict(stop)
    elif isinstance(dest.get("stop"), dict):
        carried = dict(dest["stop"])
    else:
        carried = {"requested_at": control._clock(), "checks": 0, "reason": None, "requested": False}
    if control._cgroup_identity(source) != control._cgroup_identity(dest):
        carried["requested"] = False
    return carried


def adopt_unrecorded_launch(control: api.ControlAPI, rec: dict) -> dict | None:
    """Point a cgroup-less registry row at the launch this process kept.

    The row stays the base. The handle contributes its cgroup and any unwritten cleanup, and the
    row's generation is copied back onto the handle. A handle that already says stopped is not
    written as-is: the caller confirms that cgroup and builds a new proof. Returns a finished
    answer, or None when ``rec`` is ready for cleanup.
    """
    if rec.get("cgroup"):
        return None
    run_id = rec["run_id"]
    launched = control._launched.get(run_id)
    if launched is None:  # launch not confirmed yet: keep the Stop as intent
        return control._stop_intent(rec)
    # The registry row is newer than the handle (its engine, generation, and anything else written
    # after the launch). Keep that row and take only the cgroup the handle saw, plus a cleanup
    # decision that never landed. A handle that already says stopped is confirmed again so the
    # proof is rebuilt for this generation instead of replayed.
    if launched.get("cgroup"):
        rec["cgroup"] = launched["cgroup"]
    if launched.get("cgroup_marker"):
        rec["cgroup_marker"] = launched["cgroup_marker"]
    if isinstance(launched.get("stop"), dict):
        rec["stop"] = dict(launched["stop"])
    rec.pop("stop_attestation", None)
    if rec.get("generation") is not None:
        control._launched[run_id]["generation"] = rec["generation"]
    return None


def stop(control: api.ControlAPI, rec: dict) -> dict:
    """One stop decision on ``rec``. Caller holds the run lock.

    A changed cgroup is cleaned up once more. That budget stays in this frame, so falling back to
    the retained launch cannot open another attempt.
    """
    reconfirms_left = 1
    while True:
        adopted = control._adopt_unrecorded_launch(rec)
        if adopted is not None:
            return adopted
        run_id = rec["run_id"]
        if rec["state"] == "stopped":
            res = {"code": api.STOPPED, "run_id": run_id, "state": "stopped", "repeat": True}
            # A stopped launch this process still holds was never written: try again now.
            return control._recorded(res, rec) if run_id in control._launched else res
        result = control._stop_attempt(rec, reconfirm=reconfirms_left > 0)
        if not result.pop("_reconfirm", False):
            return result
        reconfirms_left -= 1
        if reconfirms_left < 0:  # the attempt above already consumed the one reconfirm
            return {"code": api.PENDING, "run_id": run_id, "state": "pending", "reason": "cgroup_changed",
                    "recorded": False}


def stop_attempt(control: api.ControlAPI, rec: dict, *, reconfirm: bool) -> dict:
    """Request and confirm the cgroup on ``rec``, then record that decision. No recursion."""
    run_id = rec["run_id"]
    control._stop_wanted.discard(run_id)
    first = rec["state"] != "stop_pending"
    if rec.get("stop") is None:
        rec["stop"] = {"requested_at": control._clock(), "checks": 0, "reason": None, "requested": False}
    # ``requested`` is only true for the cgroup path and marker stored on the stop itself.
    # A later edit that points the run at another cgroup has not been requested.
    sent = (rec["stop"].get("cgroup"), rec["stop"].get("cgroup_marker"))
    if rec["stop"].get("requested") and sent != control._cgroup_identity(rec):
        rec["stop"]["requested"] = False
    if not rec["stop"].get("requested", True):
        # First stop, a stop intent left during launch, or an earlier request raised before it was known
        # to be sent: (re)send it. A request is not reused for a different cgroup identity.
        try:
            control._kill.request_stop(rec["cgroup"])
        except Exception as err:
            return control._pending(rec, f"cleanup_error:{type(err).__name__}")
        rec["stop"]["requested"] = True
        rec["stop"]["cgroup"] = rec.get("cgroup")
        rec["stop"]["cgroup_marker"] = rec.get("cgroup_marker")
    try:
        answer = control._kill.confirm(rec["cgroup"], control._confirm_timeout_s)
    except Exception as err:
        return control._pending(rec, f"cleanup_error:{type(err).__name__}")
    if answer not in (api.EMPTY, api.REMOVED):
        return control._pending(rec, api._PENDING_REASON.get(answer, "confirm_unknown"))
    blocked = control._block_stop(rec)
    if blocked:  # confirm said empty, but a member is still alive: that is not an attested stop
        return control._pending(rec, blocked)
    if answer == api.REMOVED:
        proof_name = "removed"
    else:
        # The kill tree reported an empty cgroup and did not remove it. This Stop removes the
        # leaf only when the path is under the known cgroup root, inside the supervised slice,
        # named for this run and carrying this run's marker. Any doubt leaves the directory
        # and stores proof empty. ``absent`` is the word for a directory already gone.
        removed = control._remove_recorded_cgroup(rec)
        if removed == "populated":
            return control._pending(rec, "cgroup_populated")
        if removed == "unproven":
            # The root was not shown to be a cgroup2 mount: the cleanup is not confirmed.
            return control._pending(rec, "confirm_unknown")
        proof_name = "removed" if removed == "removed" else "empty"
    proof = control._attestation(rec, proof=proof_name)
    if proof is None:  # cleanup ran, but this copy cannot name a generation: typed, not KeyError
        if run_id in control._stale_stops:
            # An earlier write of this run's Stop came back stale and none has landed since, so
            # this copy may be behind the record: its empty result is not answered as stopped.
            res = control._held(rec, "cgroup_changed")
            res["recorded"] = False
            if run_id in control._launched:
                control._launched[run_id] = dict(rec, stop=dict(rec["stop"]))
            return res
        res = {"code": api.STOPPED, "run_id": run_id, "state": "stopped", "repeat": not first, "recorded": False}
        if run_id in control._launched:
            control._launched[run_id] = dict(rec, state="stopped")
        return res
    rec["state"] = "stopped"
    rec["stop_attestation"] = proof
    rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason=None)
    res = {"code": api.STOPPED, "run_id": run_id, "state": "stopped", "repeat": not first}
    return control._recorded(res, rec, reconfirm=reconfirm)


def recorded(control: api.ControlAPI, res: dict, rec: dict, *, reconfirm: bool = False) -> dict:
    # The cleanup layer's answer is the truth; a failed write-back is reported, not raised. The next
    # stop then sees the old state and asks again, which is safe (cgroup.kill and pidfds repeat).
    #
    # A stale generation is not a failed disk: the record moved under us. The decision is then applied
    # to a fresh read, at most ``STALE_RETRIES`` times, and a member that joined in that window keeps
    # the stop pending. From the first stale write until a write of this run lands, what this process
    # holds of the record is not known to be current, so ``stopped`` is not answered from it: an
    # empty result that did not land answers ``pending`` (``member_alive`` when a member is seen
    # alive on the record now, else ``cgroup_changed``). That holds for a later Stop too, which may
    # be working from the launch record this process kept while the registry cannot be read.
    run_id = rec["run_id"]
    moved = run_id in control._stale_stops
    try:
        outcome = control._commit(rec)
    except api._RegistryError:
        outcome = "down"
    if outcome == "stale":
        moved = True
        # What the cleanup layer said, and the record it said it of. Every retry starts from these.
        decided, confirmed = dict(res), dict(rec)
        empty = decided.get("code") == api.STOPPED
        for _ in range(api.STALE_RETRIES):
            fresh = control._reread(rec)
            if fresh is None:
                outcome = "down"
                break
            if fresh.get("state") == "stopped":
                # An older pending or populated result must not demote a stop that already committed.
                rec.clear()
                rec.update(fresh)
                res = {"code": api.STOPPED, "run_id": fresh["run_id"], "state": "stopped", "repeat": True}
                outcome = "ok"
                break
            res = dict(decided)
            fresh["stop"] = control._carry_stop(confirmed.get("stop"), confirmed, fresh)
            if not empty:
                fresh["state"] = confirmed.get("state", fresh.get("state"))
                fresh["stop_attestation"] = None
            elif control._cgroup_identity(fresh) != control._cgroup_identity(confirmed):
                # The empty result belongs to the cgroup we confirmed, not to the one stored now.
                if reconfirm:
                    # The cleanup of the new cgroup starts from a stale write too: until one of
                    # its writes lands, it answers pending like any other unlanded stale Stop.
                    control._stale_stops.add(run_id)
                    rec.clear()
                    rec.update(fresh)
                    return {"_reconfirm": True}
                res = control._held(fresh, "cgroup_changed")
            else:
                reason = control._block_stop(fresh) or (None if fresh.get("cgroup") else "cgroup_unknown")
                if reason:
                    res = control._held(fresh, reason)
                else:
                    fresh["state"] = "stopped"
                    # Keep the proof this Stop already earned. Rebuilding from the default
                    # would drop ``removed`` on the stale-write retry.
                    prior = confirmed.get("stop_attestation")
                    proof_name = prior.get("proof") if isinstance(prior, dict) else "empty"
                    if proof_name not in ("empty", "removed"):
                        proof_name = "empty"
                    fresh["stop_attestation"] = control._attestation(fresh, proof=proof_name)
            try:
                outcome = control._commit(fresh)
            except api._RegistryError:
                outcome = "down"
            rec.clear()
            rec.update(fresh)
            if outcome != "stale":
                break
    if outcome == "unattested" and rec.get("state") == "stopped":
        # A refused proof is not a failed disk. Pending, never stopped.
        if moved:
            control._stale_stops.add(run_id)
        return control._refused_attestation(rec)
    if outcome == "ok":
        control._stale_stops.discard(run_id)
    elif moved:
        control._stale_stops.add(run_id)
        if res.get("code") == api.STOPPED or (
                res.get("code") == api.PENDING and res.get("reason") == "cgroup_changed"):
            # One read, for the reason only: a member seen alive now is named; anything else, an
            # unreadable record included, is a record that changed. A retry already held as
            # ``cgroup_changed`` gets this read too: a member may have joined after that retry read
            # the record. One held as ``member_alive`` is left as it is, so a read that fails here
            # does not un-name a member this Stop saw.
            latest = control._reread(rec)
            joined = latest is not None and control._block_stop(latest) == "member_alive"
            res = control._held(rec, "member_alive" if joined else "cgroup_changed", checked=False)
    if outcome != "ok":
        res["recorded"] = False
        if run_id in control._launched:  # keep the decision with the launch until a write lands
            control._launched[run_id] = dict(rec, stop=dict(rec["stop"]) if rec.get("stop") else None)
    else:
        control._launched.pop(run_id, None)  # the cgroup is in the registry now
    return res


def block_stop(control: api.ControlAPI, rec: dict) -> str | None:
    """A stop is not attested while a member's process is still alive.

    An error from the process table is not proof the member is gone, so it stays a pending reason
    instead of escaping ``call``.
    """
    try:
        for member in rec.get("members") or []:
            if control._process_alive(member.get("pid")):
                return "member_alive"
    except Exception as err:
        return f"cleanup_error:{type(err).__name__}"
    return None


def attestation(rec: dict, *, proof: str = "empty") -> dict | None:
    """Proof for the cgroup identity on ``rec``. None when that record has no generation to bind.

    ``proof`` is ``removed`` only when this Stop removed the cgroup directory, and ``empty`` when
    the directory was already absent or is still on disk with no live process.
    """
    if "generation" not in rec:
        return None
    members = rec.get("members") or []
    return {"proof": proof, "cgroup": rec.get("cgroup"), "cgroup_marker": rec.get("cgroup_marker"),
            "member_ids": sorted(member["member_id"] for member in members),
            "generation": rec["generation"]}


def known_cgroup_root(control: api.ControlAPI) -> api.Path | None:
    """The cgroup root the cleanup layer names, or None when this Stop cannot prove one."""
    kill = control._kill
    root = getattr(kill, "cgroup_root", None)
    if root is None:
        daemon = getattr(kill, "_daemon", None)
        manager = getattr(daemon, "manager", None) if daemon is not None else None
        root = getattr(manager, "cgroup_root", None)
    if isinstance(root, api.Path):
        return root
    if isinstance(root, str) and root:
        return api.Path(root)
    return None


def identity_matches(info: api.os.stat_result, identity: object) -> bool:
    """True when no inode was recorded, or the directory is that inode.

    A recorded identity that is not this directory is doubt. An absent identity is
    the record shape this tree stores today (a minted ``cgroup_marker`` and no
    ``cgroup_identity``); the marker string is required separately.
    """
    if identity is None:
        return True
    if not isinstance(identity, dict):
        return False
    dev, ino = identity.get("st_dev"), identity.get("st_ino")
    if type(dev) is not int or type(ino) is not int or dev < 0 or ino < 0:
        return False
    return info.st_dev == dev and info.st_ino == ino


def listed_pid_alive(pid: int) -> bool | None:
    """True when alive, False when gone, None when the read did not say.

    Same answers as the daemon walk's ``pid_alive``. Only ENOENT and ESRCH mean the
    process is gone. A zombie is gone. Any other error is unknown and is not death.
    """
    try:
        text = api.Path(f"/proc/{pid}/stat").read_text()
    except OSError as exc:
        if exc.errno in (api.errno.ENOENT, api.errno.ESRCH):
            return False
        return None
    try:
        state = text[text.rindex(")") + 2:].split()[0]
    except (ValueError, IndexError):
        return True
    return state not in ("Z", "X")


def held_subtree_populated(control: api.ControlAPI, parent_fd: int, name: str, info: api.os.stat_result) -> bool | None:
    """The re-read after a refused rmdir, through the held parent fd, never by a path.

    True when a level says populated or a listed pid is alive. False when the subtree was
    read clear. None on doubt: the read could not be made, the leaf is gone from the held
    parent, a pid is not positive, or a pid's read did not say. The walk bounds are the
    daemon walk's two constants, read at the call, so a second copy cannot drift.
    """
    from recursion_core.daemon import read_held_cgroup
    walked = read_held_cgroup(parent_fd, name, (info.st_dev, info.st_ino))
    if walked is None or walked == "absent":
        return None
    pids, populated = walked
    if populated:
        return True
    unknown = False
    for pid in pids:
        if pid <= 0:
            return None
        alive = control._listed_pid_alive(pid)
        if alive is True:
            return True
        if alive is None:
            unknown = True
    if unknown:
        return None
    return False


def proved_cgroup_directory(control: api.ControlAPI, rec: dict) -> api.Path | str | None:
    """The leaf to remove, ``absent`` when that leaf is already gone, or None on any doubt.

    Doubt includes: no known cgroup root, a path that is not under that root, a path
    outside the supervised slice, a leaf that is not this run's unit, a missing marker,
    a symlink at any component, or a path that climbs out of the root.
    """
    root = control._known_cgroup_root()
    group = rec.get("cgroup")
    run_id = rec.get("run_id")
    marker = rec.get("cgroup_marker")
    if root is None or not isinstance(marker, str) or not marker:
        return None
    if not isinstance(run_id, str) or api._RUN_ID.fullmatch(run_id) is None:
        return None
    unit = f"recursion-run-{run_id}.service"
    if not root.is_absolute():
        return None
    try:
        root_info = root.lstat()
    except OSError:
        return None
    if api.stat.S_ISLNK(root_info.st_mode) or not api.stat.S_ISDIR(root_info.st_mode):
        return None
    if (not isinstance(group, str) or not group.startswith("/") or "\x00" in group
            or ".." in api.Path(group).parts or not api._UNIT.fullmatch(unit)
            or api.Path(group).name != unit):
        return None
    parts = [part for part in group.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        return None
    if api._SUPERVISED_SLICE not in parts[:-1]:
        return None
    directory = root
    try:
        for part in parts[:-1]:
            directory = directory / part
            info = directory.lstat()
            if api.stat.S_ISLNK(info.st_mode) or not api.stat.S_ISDIR(info.st_mode):
                return None
        directory = directory / parts[-1]
        directory.relative_to(root)
    except OSError as exc:
        return "absent" if exc.errno == api.errno.ENOENT else None
    except ValueError:
        return None
    return directory


def open_nofollow(root: api.Path, parts: tuple[str, ...]) -> int:
    """An fd for ``root / parts``. Each component is opened with ``O_DIRECTORY|O_NOFOLLOW``.

    The caller releases the fd. A symlink at any component raises ``OSError`` and every fd
    opened on the way is released here.
    """
    nofollow = getattr(api.os, "O_NOFOLLOW", 0)
    directory_flag = getattr(api.os, "O_DIRECTORY", 0)
    if not nofollow or not directory_flag:
        raise OSError(api.errno.ELOOP, "directory open would follow a link")
    flags = api.os.O_RDONLY | directory_flag | nofollow | getattr(api.os, "O_CLOEXEC", 0)
    fd = api.os.open(root, flags)
    try:
        for part in parts:
            nxt = api.os.open(part, flags, dir_fd=fd)
            prev, fd = fd, nxt
            api.os.close(prev)
        held, fd = fd, -1
        return held
    finally:
        if fd >= 0:
            api.os.close(fd)


def opened_parent_matches(root: api.Path, parts: tuple[str, ...], parent_fd: int) -> bool:
    """True when the path still names the directory the fd has open."""
    try:
        info = root.lstat() if not parts else root.joinpath(*parts).lstat()
    except OSError:
        return False
    if api.stat.S_ISLNK(info.st_mode) or not api.stat.S_ISDIR(info.st_mode):
        return False
    opened = api.os.fstat(parent_fd)
    return info.st_dev == opened.st_dev and info.st_ino == opened.st_ino


def remove_recorded_cgroup(control: api.ControlAPI, rec: dict) -> str:
    """Remove this run's cgroup directory only when the path is proved.

    ``removed``: this call's ``rmdir`` of the leaf name relative to the held parent
    succeeded, the held parent no longer holds the leaf name, and the recorded path still
    names that parent. The rmdir removes the name, not the checked inode: a leaf renamed
    in its parent and replaced by an empty folder between the identity stat and the rmdir
    is not told apart.
    ``absent``: the proved directory was already gone. This call did not remove it.
    ``populated``: a re-read shows a process, the re-read could not be made, or after the
    removal call the held parent still holds the leaf name or the recorded path no longer
    names the held parent.
    ``empty``: the directory stays. Every doubt is this word, and so is a clear re-read
    after ``rmdir`` answers anything other than ``ENOENT``.
    ``unproven``: the leaf is gone from the held parent, or was removed, or a parent is
    missing, but the held folder is not shown to lie on a cgroup2 mount. Only that kernel
    keeps a cgroup from being moved out of its parent, so a gone leaf proves nothing and
    the Stop stays pending.
    The parent is opened with ``O_DIRECTORY|O_NOFOLLOW`` and the leaf name is removed
    relative to that fd, so a symlink swapped in for a parent is not followed. The re-read
    after a refused rmdir and the check after a done one go through that same fd.
    A symlink is not removed. Entries inside the directory are not unlinked.
    """
    found = control._proved_cgroup_directory(rec)
    if found is None:
        return "empty"
    if found == "absent":
        return "absent" if control._root_on_cgroup2() else "unproven"
    directory = found
    root = control._known_cgroup_root()
    if root is None:
        return "empty"
    try:
        parents = directory.relative_to(root).parts[:-1]
    except ValueError:
        return "empty"
    parent_fd: int | None = None
    try:
        try:
            parent_fd = control._open_nofollow(root, parents)
        except OSError as exc:
            if exc.errno == api.errno.ENOENT:
                return "absent" if control._root_on_cgroup2() else "unproven"
            return "empty"
        if not control._opened_parent_matches(root, parents, parent_fd):
            return "empty"
        from recursion_core.daemon import held_cgroup2_mount
        try:
            info = api.os.stat(directory.name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError as exc:
            if exc.errno == api.errno.ENOENT:
                return "absent" if held_cgroup2_mount(parent_fd) else "unproven"
            return "empty"
        except (ValueError, TypeError):
            return "empty"
        if api.stat.S_ISLNK(info.st_mode) or not api.stat.S_ISDIR(info.st_mode):
            return "empty"
        if not control._identity_matches(info, rec.get("cgroup_identity")):
            return "empty"
        try:
            api.os.rmdir(directory.name, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == api.errno.ENOENT:
                return "absent" if held_cgroup2_mount(parent_fd) else "unproven"
            # ENOENT is the only rmdir error that means the directory is gone.
            # Every other error, including EBUSY and ENOTEMPTY, is re-read through the
            # held parent fd, never by a path built again.
            # Only a finished clear re-read is empty. Anything else is not proved.
            live = control._held_subtree_populated(parent_fd, directory.name, info)
            if live is False:
                return "empty"
            return "populated"
        except (ValueError, TypeError):
            return "empty"
        from recursion_core.daemon import held_leaf_gone
        if not held_leaf_gone(parent_fd, directory.name):
            return "populated"
        if not control._opened_parent_matches(root, parents, parent_fd):
            return "populated"  # the removed leaf's parent is no longer at the recorded path
        if not held_cgroup2_mount(parent_fd):
            return "unproven"
        return "removed"
    finally:
        if parent_fd is not None:
            api.os.close(parent_fd)
