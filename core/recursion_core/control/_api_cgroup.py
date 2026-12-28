"""Cgroup verification, process-liveness checks, and safe directory removal for ``ControlAPI``.

Internal helper module composed into ``recursion_core.control.api.ControlAPI``.
No imports from ``recursion_core.control.api`` or ``recursion_core.control._api_stop``.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import stat
import sys as _sys

# A user service launched with no Slice= property lands in app.slice. A removal that
# cannot show that parent is not this run's supervised cgroup.
_RUN_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_UNIT = re.compile(r"recursion-run-[a-zA-Z0-9_-]{1,64}\.service")
_SUPERVISED_SLICE = "app.slice"
_API_MODULE = "recursion_core.control.api"


def _api_attr(name: str, default):
    mod = _sys.modules.get(_API_MODULE)
    return getattr(mod, name, default) if mod is not None else default


# Cgroup proof, member-liveness, attestation, and safe leaf removal helpers for ControlAPI.
class _ApiCgroupMixin:
    def _process_alive(self, pid: int | None) -> bool:
        checker = getattr(self._registry, "process_alive", None)
        if checker is None or pid is None:
            return False
        return bool(checker(pid))

    def _block_stop(self, rec: dict) -> str | None:
        """A stop is not attested while a member's process is still alive.

        An error from the process table is not proof the member is gone, so it stays a pending reason
        instead of escaping ``call``.
        """
        try:
            for member in rec.get("members") or []:
                if self._process_alive(member.get("pid")):
                    return "member_alive"
        except Exception as err:
            return f"cleanup_error:{type(err).__name__}"
        return None

    def _attestation(self, rec: dict, *, proof: str = "empty") -> dict | None:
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

    def _known_cgroup_root(self) -> Path | None:
        """The cgroup root the cleanup layer names, or None when this Stop cannot prove one."""
        kill = self._kill
        root = getattr(kill, "cgroup_root", None)
        if root is None:
            daemon = getattr(kill, "_daemon", None)
            manager = getattr(daemon, "manager", None) if daemon is not None else None
            root = getattr(manager, "cgroup_root", None)
        path_cls = _api_attr("Path", Path)
        if isinstance(root, path_cls):
            return root
        if isinstance(root, str) and root:
            return path_cls(root)
        return None

    def _identity_matches(self, info: os.stat_result, identity: object) -> bool:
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

    def _listed_pid_alive(self, pid: int) -> bool | None:
        """True when alive, False when gone, None when the read did not say.

        Same answers as the daemon walk's ``pid_alive``. Only ENOENT and ESRCH mean the
        process is gone. A zombie is gone. Any other error is unknown and is not death.
        """
        path_cls = _api_attr("Path", Path)
        errno_mod = _api_attr("errno", errno)
        try:
            text = path_cls(f"/proc/{pid}/stat").read_text()
        except OSError as exc:
            if exc.errno in (errno_mod.ENOENT, errno_mod.ESRCH):
                return False
            return None
        try:
            state = text[text.rindex(")") + 2:].split()[0]
        except (ValueError, IndexError):
            return True
        return state not in ("Z", "X")

    def _held_subtree_populated(self, parent_fd: int, name: str, info: os.stat_result) -> bool | None:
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
            alive = self._listed_pid_alive(pid)
            if alive is True:
                return True
            if alive is None:
                unknown = True
        if unknown:
            return None
        return False

    def _proved_cgroup_directory(self, rec: dict) -> Path | str | None:
        """The leaf to remove, ``absent`` when that leaf is already gone, or None on any doubt.

        Doubt includes: no known cgroup root, a path that is not under that root, a path
        outside the supervised slice, a leaf that is not this run's unit, a missing marker,
        a symlink at any component, or a path that climbs out of the root.
        """
        root = self._known_cgroup_root()
        group = rec.get("cgroup")
        run_id = rec.get("run_id")
        marker = rec.get("cgroup_marker")
        run_id_pat = _api_attr("_RUN_ID", _RUN_ID)
        unit_pat = _api_attr("_UNIT", _UNIT)
        supervised_slice = _api_attr("_SUPERVISED_SLICE", _SUPERVISED_SLICE)
        path_cls = _api_attr("Path", Path)
        stat_mod = _api_attr("stat", stat)
        errno_mod = _api_attr("errno", errno)
        if root is None or not isinstance(marker, str) or not marker:
            return None
        if not isinstance(run_id, str) or run_id_pat.fullmatch(run_id) is None:
            return None
        unit = f"recursion-run-{run_id}.service"
        if not root.is_absolute():
            return None
        try:
            root_info = root.lstat()
        except OSError:
            return None
        if stat_mod.S_ISLNK(root_info.st_mode) or not stat_mod.S_ISDIR(root_info.st_mode):
            return None
        if (not isinstance(group, str) or not group.startswith("/") or "\x00" in group
                or ".." in path_cls(group).parts or not unit_pat.fullmatch(unit)
                or path_cls(group).name != unit):
            return None
        parts = [part for part in group.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            return None
        if supervised_slice not in parts[:-1]:
            return None
        directory = root
        try:
            for part in parts[:-1]:
                directory = directory / part
                info = directory.lstat()
                if stat_mod.S_ISLNK(info.st_mode) or not stat_mod.S_ISDIR(info.st_mode):
                    return None
            directory = directory / parts[-1]
            directory.relative_to(root)
        except OSError as exc:
            return "absent" if exc.errno == errno_mod.ENOENT else None
        except ValueError:
            return None
        return directory

    def _opened_parent_matches(self, root: Path, parts: tuple[str, ...], parent_fd: int) -> bool:
        """True when the path still names the directory the fd has open."""
        try:
            info = root.lstat() if not parts else root.joinpath(*parts).lstat()
        except OSError:
            return False
        stat_mod = _api_attr("stat", stat)
        if stat_mod.S_ISLNK(info.st_mode) or not stat_mod.S_ISDIR(info.st_mode):
            return False
        opened = _api_attr("os", os).fstat(parent_fd)
        return info.st_dev == opened.st_dev and info.st_ino == opened.st_ino

    def _remove_recorded_cgroup(self, rec: dict) -> str:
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
        found = self._proved_cgroup_directory(rec)
        if found is None:
            return "empty"
        if found == "absent":
            return "absent" if self._root_on_cgroup2() else "unproven"
        directory = found
        root = self._known_cgroup_root()
        if root is None:
            return "empty"
        try:
            parents = directory.relative_to(root).parts[:-1]
        except ValueError:
            return "empty"
        parent_fd: int | None = None
        try:
            try:
                parent_fd = self._open_nofollow(root, parents)
            except OSError as exc:
                if exc.errno == _api_attr("errno", errno).ENOENT:
                    return "absent" if self._root_on_cgroup2() else "unproven"
                return "empty"
            if not self._opened_parent_matches(root, parents, parent_fd):
                return "empty"
            from recursion_core.daemon import held_cgroup2_mount
            try:
                info = _api_attr("os", os).stat(directory.name, dir_fd=parent_fd, follow_symlinks=False)
            except OSError as exc:
                if exc.errno == _api_attr("errno", errno).ENOENT:
                    return "absent" if held_cgroup2_mount(parent_fd) else "unproven"
                return "empty"
            except (ValueError, TypeError):
                return "empty"
            stat_mod = _api_attr("stat", stat)
            if stat_mod.S_ISLNK(info.st_mode) or not stat_mod.S_ISDIR(info.st_mode):
                return "empty"
            if not self._identity_matches(info, rec.get("cgroup_identity")):
                return "empty"
            try:
                _api_attr("os", os).rmdir(directory.name, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == _api_attr("errno", errno).ENOENT:
                    return "absent" if held_cgroup2_mount(parent_fd) else "unproven"
                # ENOENT is the only rmdir error that means the directory is gone.
                # Every other error, including EBUSY and ENOTEMPTY, is re-read through the
                # held parent fd, never by a path built again.
                # Only a finished clear re-read is empty. Anything else is not proved.
                live = self._held_subtree_populated(parent_fd, directory.name, info)
                if live is False:
                    return "empty"
                return "populated"
            except (ValueError, TypeError):
                return "empty"
            from recursion_core.daemon import held_leaf_gone
            if not held_leaf_gone(parent_fd, directory.name):
                return "populated"
            if not self._opened_parent_matches(root, parents, parent_fd):
                return "populated"  # the removed leaf's parent is no longer at the recorded path
            if not held_cgroup2_mount(parent_fd):
                return "unproven"
            return "removed"
        finally:
            if parent_fd is not None:
                _api_attr("os", os).close(parent_fd)
