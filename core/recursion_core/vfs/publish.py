"""Write-back to the host checkout, only through an explicit, one-use host approval.

Three steps, each refusing with ``PublishRefused`` (``ApprovalRefused`` for the token):

1. ``prepare_publish(mount, branch, root)`` builds an immutable ``PublishPlan``: the root, the branch and
   its generation, the base and target tree digests, every change (``add``, ``modify``, ``delete`` with
   the old and new digests), the blob set of new contents, a summary and the ordered ASCII approval lines
   the host shows. ``digest`` is the SHA-256 of those lines.
2. ``issue_approval(plan, approved=...)`` takes the host's answer. Only the literal ``bool`` ``True``
   approves: ``1``, ``"yes"`` and every other truthy value are refused. The token it returns names the
   plan digest, the branch and the generation, and is good for one ``materialize`` only.
3. ``materialize(plan, token)`` consumes the token first (a replayed, unknown or mismatched token is
   refused, and consumed), checks the branch is still at the plan's generation, refuses a Windows
   publish of more than one file before any byte is written, then reads the checkout again and refuses
   (``host_changed``) unless the root has the same identity and the tree has the captured base digest.
   Each file is checked once more just before its swap.

How files land:

* POSIX, any number of files: one sibling staging directory inside the root, made ``0o700`` and
  ``fchmod``-ed so, holds each new content as a ``0o600`` file (a modified file then takes the mode it had);
  a umask such as ``002`` cannot widen either. Every step runs relative to directory descriptors opened
  with ``O_NOFOLLOW``. A modified file is swapped with ``renameat2(RENAME_EXCHANGE)`` where the kernel has
  it, else retained in staging before a non-clobbering link. Added files use ``RENAME_NOREPLACE`` or a link.
  a removed file moves into the staging directory. New directories are made ``0o700``. Any failure rolls
  every landed step back in reverse order using the actual displaced files and removes the
  staging directory; the error then names ``rolled_back`` or, if a step could not be undone,
  ``rollback_incomplete``. An incomplete rollback preserves staging and reports its recovery path.
* Windows (``platform == "nt"``): a multi-file publish is refused (``windows_multi_file``) before anything
  is written, since NTFS offers no exchange and no directory handles to Python. A single file is checked,
  staged beside its target and swapped with ``os.replace`` (``os.rename`` for an added file, which never
  replaces on Windows).

After a publish the mount's base no longer matches the host: capture again for further work.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
import sys
from dataclasses import dataclass, field
from types import MappingProxyType

from recursion_core.vfs import names
from recursion_core.vfs.guard import PathGuard
from recursion_core.vfs.capture import CaptureRefused, capture_tree, FILE_ATTRIBUTE_REPARSE_POINT
from recursion_core.vfs.overlay import Branch, Mount

LINES_VERSION = "lazy_vfs.publish.v1"
STAGE_PREFIX = ".lazy-vfs-stage-"
STAGE_DIR_MODE = 0o700
STAGE_FILE_MODE = 0o600
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2


class PublishRefused(Exception):
    """Nothing was published (or everything was rolled back). ``code`` is one stable word."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


class ApprovalRefused(PublishRefused):
    """The approval or its token was refused."""


@dataclass(frozen=True, slots=True)
class Change:
    name: str
    action: str
    old_sha256: object
    new_sha256: object


@dataclass(frozen=True)
class PublishPlan:
    root: str
    branch_id: int
    generation: int
    base_digest: str
    target_digest: str
    changes: tuple
    summary: str
    blobs: MappingProxyType
    approval_lines: tuple
    digest: str
    mount: Mount = field(compare=False, repr=False)


@dataclass(frozen=True, slots=True)
class ApprovalToken:
    nonce: str
    plan_digest: str
    branch_id: int
    generation: int


@dataclass(frozen=True, slots=True)
class PublishResult:
    written: tuple
    deleted: tuple
    method: str
    verified: bool


def _shown_root(root: str) -> str:
    return root.encode("ascii", "backslashreplace").decode("ascii")


def prepare_publish(mount, branch, root) -> PublishPlan:
    """The immutable plan of what publishing ``branch`` to ``root`` would change."""
    if type(mount) is not Mount or type(branch) is not Branch or branch.mount is not mount:
        raise PublishRefused("bad_branch", "prepare_publish takes a mount and one of its branches")
    if type(mount.base.root) is not str or type(root) is not str or os.path.abspath(root) != mount.base.root:
        raise PublishRefused("wrong_root", "the plan's root is the root the mount was captured from")
    view = branch.view()
    base = mount.base.files
    visible = dict(view.items())
    base_dirs = {part for name in base for part in names.ancestors(name)}
    target_dirs = {part for name in visible for part in names.ancestors(name)}
    if set(visible) & base_dirs or set(base) & target_dirs:
        raise PublishRefused("directory_transition", "file/directory transitions are not supported")
    excluded = frozenset(item.lower() for item in mount.base.exclude)
    changes = []
    blobs = {}
    for name in sorted(set(base) | set(visible)):
        old, new = base.get(name), visible.get(name)
        if old is not None and new is not None and old.sha256 == new.sha256:
            continue
        if names.components(name)[0].lower() in excluded:
            raise PublishRefused("excluded_path", "%s is beneath an excluded top-level name" % name)
        action = "add" if old is None else ("delete" if new is None else "modify")
        changes.append(Change(name, action, old.sha256 if old else None, new.sha256 if new else None))
        if new is not None:
            blobs[new.sha256] = new
    target = view.tree_digest()
    counts = {action: sum(1 for c in changes if c.action == action) for action in ("add", "modify", "delete")}
    summary = "add=%d modify=%d delete=%d" % (counts["add"], counts["modify"], counts["delete"])
    lines = [LINES_VERSION, "root=%s" % _shown_root(mount.base.root), "branch=%d" % branch.id,
             "generation=%d" % view.generation, "base=%s" % mount.base.tree_digest, "target=%s" % target,
             "summary=%s" % summary]
    for change in changes:
        lines.append("change=%s %s %s %s" % (change.action, change.name, change.old_sha256 or "-",
                                             change.new_sha256 or "-"))
    digest = hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()
    return PublishPlan(mount.base.root, branch.id, view.generation, mount.base.tree_digest, target,
                       tuple(changes), summary, MappingProxyType(blobs), tuple(lines), digest, mount)


def _binding(plan):
    fields = (plan.root, plan.branch_id, plan.generation, plan.base_digest, plan.target_digest,
              tuple((c.name, c.action, c.old_sha256, c.new_sha256) for c in plan.changes),
              plan.summary, tuple(plan.approval_lines), plan.digest, id(plan.mount))
    blobs = tuple(sorted((key, blob.sha256, blob.size, blob.data) for key, blob in plan.blobs.items()))
    return fields, blobs


def issue_approval(plan, *, approved) -> ApprovalToken:
    """A one-use token for ``plan``, only when ``approved`` is the literal ``True``."""
    if type(plan) is not PublishPlan:
        raise ApprovalRefused("bad_plan", "issue_approval takes a PublishPlan")
    if type(approved) is not bool or approved is not True:
        raise ApprovalRefused("not_approved", "only the literal True approves a publish")
    nonce = secrets.token_hex(16)
    with plan.mount.publish_lock:
        plan.mount.tokens[nonce] = (plan, _binding(plan))
    return ApprovalToken(nonce, plan.digest, plan.branch_id, plan.generation)


def _consume(plan: PublishPlan, token) -> None:
    if type(token) is not ApprovalToken:
        raise ApprovalRefused("no_token", "materialize needs the token issue_approval returned")
    with plan.mount.publish_lock:
        held = plan.mount.tokens.pop(token.nonce, None)
    if held is None:
        raise ApprovalRefused("replay_or_unknown", "the token was used already or never issued")
    if held[0] is not plan or held[1] != _binding(plan) or (
            token.plan_digest, token.branch_id, token.generation) != (plan.digest, plan.branch_id, plan.generation):
        raise ApprovalRefused("mismatch", "the token was issued for another plan, branch or generation")


def materialize(plan, token, *, platform=None) -> PublishResult:
    """Write the approved plan to the host checkout, or refuse with nothing written."""
    if type(plan) is not PublishPlan:
        raise PublishRefused("bad_plan", "materialize takes a PublishPlan")
    _consume(plan, token)
    for digest, blob in plan.blobs.items():
        if blob.sha256 != digest or hashlib.sha256(blob.data).hexdigest() != digest:
            raise ApprovalRefused("mismatch", "blob content does not match its approved digest")
    mount = plan.mount
    branch = mount.branch(plan.branch_id)
    view = branch.view()
    if view.generation != plan.generation or view.tree_digest() != plan.target_digest:
        raise PublishRefused("stale_generation", "the branch moved on after the plan was approved")
    platform = os.name if platform is None else platform
    if platform == "nt" and len(plan.changes) > 1:
        raise PublishRefused("windows_multi_file", "Windows publishes one file at a time; this plan has %d"
                             % len(plan.changes))
    stage = secrets.token_hex(8)
    with mount.write_lock:
        _verify_host(plan)
        if not plan.changes:
            return PublishResult((), (), "none", True)
        if platform == "nt":
            method = _publish_by_path(plan, stage)
        elif _by_fd_supported():
            method = _publish_by_fd(plan, stage)
        else:
            raise PublishRefused("platform_unsupported", "this host offers no directory descriptors")
        verified = _host_digest(plan) == plan.target_digest
    written = tuple(c.name for c in plan.changes if c.action != "delete")
    deleted = tuple(c.name for c in plan.changes if c.action == "delete")
    return PublishResult(written, deleted, method, verified)


def _host_digest(plan: PublishPlan):
    try:
        return capture_tree(plan.root, exclude=plan.mount.base.exclude).tree_digest
    except CaptureRefused:
        return None


def _verify_host(plan: PublishPlan) -> None:
    try:
        now = capture_tree(plan.root, exclude=plan.mount.base.exclude)
    except CaptureRefused as exc:
        raise PublishRefused("host_changed", "the checkout cannot be read again: %s" % exc.code) from None
    if now.identity != plan.mount.base.identity:
        raise PublishRefused("host_changed", "the root is another directory than the one captured")
    if now.tree_digest != plan.base_digest:
        raise PublishRefused("host_changed", "the checkout changed after it was captured")


def _by_fd_supported() -> bool:
    for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"):
        if not hasattr(os, flag):
            return False
    if os.listdir not in os.supports_fd or not hasattr(os, "fchmod"):
        return False
    return all(fn in os.supports_dir_fd for fn in (os.open, os.stat, os.mkdir, os.rename, os.unlink, os.rmdir,
                                                   os.chmod))


def _sha_of_fd(fd: int) -> str:
    digest = hashlib.sha256()
    while True:
        block = os.read(fd, 1 << 20)
        if not block:
            return digest.hexdigest()
        digest.update(block)


# -- POSIX: everything relative to held directory descriptors ---------------------------------------------------

def _rename2_fn():
    if not sys.platform.startswith("linux"):
        return None
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except (OSError, AttributeError):
        return None
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    return fn


def _rename2(fn, src_fd, src, dst_fd, dst, flags) -> bool:
    """True when ``renameat2`` did it; False when this kernel or file system does not offer the flag."""
    if fn is None:
        return False
    import ctypes
    if fn(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), flags) == 0:
        return True
    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EINVAL, getattr(errno, "ENOTSUP", -1), getattr(errno, "EOPNOTSUPP", -1)):
        return False
    raise OSError(err, os.strerror(err), dst)


def _publish_by_fd(plan: PublishPlan, nonce: str) -> str:
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
    read_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | cloexec
    write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | cloexec
    exchange = _rename2_fn()
    used = {"exchange": False, "replace": False}
    fds: list[int] = []
    held_parents: dict[tuple, int] = {}
    held_order: list[tuple] = []
    undo: list[tuple] = []
    root_fd = None
    stage = STAGE_PREFIX + nonce
    stage_made = False
    stage_fd = None
    preserve_stage = False
    committed = False
    try:
        root_fd = os.open(plan.root, dir_flags)
        fds.append(root_fd)
        held = os.fstat(root_fd)
        if (held.st_dev, held.st_ino) != plan.mount.base.identity:
            raise PublishRefused("host_changed", "the root is another directory than the one captured")
        os.mkdir(stage, STAGE_DIR_MODE, dir_fd=root_fd)
        stage_made = True
        stage_fd = os.open(stage, dir_flags, dir_fd=root_fd)
        fds.append(stage_fd)
        os.fchmod(stage_fd, STAGE_DIR_MODE)
        root_id = plan.mount.base.identity
        dir_ids = {"": root_id}
        max_held_parents = 16

        def cache_parent(parts: tuple, fd: int) -> None:
            if not parts:
                return
            if parts in held_parents:
                held_order.remove(parts)
                held_order.append(parts)
                return
            while len(held_order) >= max_held_parents:
                evicted = held_order.pop(0)
                evicted_fd = held_parents.pop(evicted)
                try:
                    os.fsync(evicted_fd)
                finally:
                    os.close(evicted_fd)
            held_parents[parts] = fd
            held_order.append(parts)

        def open_parent(parts: tuple, create: bool, label: str) -> tuple:
            if not parts:
                return root_fd, root_id
            if parts in held_parents:
                held_order.remove(parts)
                held_order.append(parts)
                return held_parents[parts], dir_ids["/".join(parts)]
            current = root_fd
            cur_id = root_id
            try:
                for depth, part in enumerate(parts):
                    key = "/".join(parts[:depth + 1])
                    created = False
                    try:
                        child = os.open(part, dir_flags, dir_fd=current)
                    except FileNotFoundError:
                        if not create:
                            raise PublishRefused("host_changed", "%s lost its directory" % label) from None
                        os.mkdir(part, STAGE_DIR_MODE, dir_fd=current)
                        created = True
                        undo.append(("mkdir", parts[:depth], cur_id, part, None))
                        child = os.open(part, dir_flags, dir_fd=current)
                    try:
                        if created:
                            os.fchmod(child, STAGE_DIR_MODE)
                        info = os.fstat(child)
                        child_id = (info.st_dev, info.st_ino)
                        if created:
                            dir_ids[key] = child_id
                            undo[-1] = ("mkdir", parts[:depth], cur_id, part, child_id)
                        elif key in dir_ids and dir_ids[key] != child_id:
                            raise PublishRefused("host_changed", "parent directory moved")
                        else:
                            dir_ids[key] = child_id
                    except BaseException:
                        os.close(child)
                        raise
                    if current != root_fd:
                        os.close(current)
                    current = child
                    cur_id = child_id
                cache_parent(parts, current)
                return current, cur_id
            except BaseException:
                if current != root_fd and held_parents.get(parts) != current:
                    os.close(current)
                raise

        checked_ids = {}

        def check_leaf(parent: int, leaf: str, change: Change) -> int:
            if change.action == "add":
                try:
                    os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    return 0
                raise PublishRefused("host_changed", "%s appeared on the host" % change.name)
            try:
                fd = os.open(leaf, read_flags, dir_fd=parent)
            except OSError:
                raise PublishRefused("host_changed", "%s is gone or not a plain file" % change.name) from None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _sha_of_fd(fd) != change.old_sha256:
                    raise PublishRefused("host_changed", "%s changed on the host during review" % change.name)
                checked_ids[change.name] = (info.st_dev, info.st_ino)
                return stat.S_IMODE(info.st_mode)
            finally:
                os.close(fd)

        def verify_displaced(entry, change):
            fd = os.open(entry, read_flags, dir_fd=stage_fd)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _sha_of_fd(fd) != change.old_sha256:
                    raise PublishRefused("host_changed", "displaced content changed before swap")
                if (info.st_dev, info.st_ino) != checked_ids[change.name]:
                    raise PublishRefused("host_changed", "displaced identity changed before swap")
            finally:
                os.close(fd)

        def verify_confined(keys=None) -> None:
            now_root = os.open(plan.root, dir_flags)
            try:
                rinfo = os.fstat(now_root)
                if (rinfo.st_dev, rinfo.st_ino) != root_id:
                    raise PublishRefused("host_changed", "the root moved during publish")
                targets = dir_ids.keys() if keys is None else keys
                for key in targets:
                    if not key:
                        continue
                    expected_id = dir_ids[key]
                    cur = now_root
                    try:
                        for part in key.split("/"):
                            nxt = os.open(part, dir_flags, dir_fd=cur)
                            if cur != now_root:
                                os.close(cur)
                            cur = nxt
                        cur_info = os.fstat(cur)
                        if (cur_info.st_dev, cur_info.st_ino) != expected_id:
                            raise PublishRefused("host_changed", "parent directory moved outside root")
                    except OSError:
                        raise PublishRefused("host_changed", "parent directory moved outside root") from None
                    finally:
                        if cur != now_root:
                            os.close(cur)
            finally:
                os.close(now_root)

        staged = {}
        staged_ids = {}
        for index, change in enumerate(plan.changes):
            if change.action == "delete":
                continue
            entry = "f%d" % index
            fd = os.open(entry, write_flags, STAGE_FILE_MODE, dir_fd=stage_fd)
            try:
                os.fchmod(fd, STAGE_FILE_MODE)
                data = plan.blobs[change.new_sha256].data
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
                sinfo = os.fstat(fd)
                staged_ids[change.name] = (sinfo.st_dev, sinfo.st_ino)
            finally:
                os.close(fd)
            staged[change.name] = entry
        for index, change in enumerate(plan.changes):
            parts = tuple(names.components(change.name)[:-1])
            leaf = names.components(change.name)[-1]
            parent, parent_id = open_parent(parts, change.action == "add", change.name)
            mode = check_leaf(parent, leaf, change)
            verify_confined(("/".join(parts),) if parts else ())
            if change.action == "modify":
                entry = staged[change.name]
                os.chmod(entry, mode, dir_fd=stage_fd)
                if _rename2(exchange, stage_fd, entry, parent, leaf, RENAME_EXCHANGE):
                    used["exchange"] = True
                    undo.append(("exchanged", parts, parent_id, leaf,
                                 (entry, staged_ids[change.name], change.new_sha256)))
                    verify_displaced(entry, change)
                else:
                    backup = "b%d" % index
                    os.rename(leaf, backup, src_dir_fd=parent, dst_dir_fd=stage_fd)
                    undo.append(("displaced", parts, parent_id, leaf, (backup, mode)))
                    verify_displaced(backup, change)
                    os.link(entry, leaf, src_dir_fd=stage_fd, dst_dir_fd=parent, follow_symlinks=False)
                    undo.append(("added", parts, parent_id, leaf, (staged_ids[change.name], change.new_sha256)))
                    os.unlink(entry, dir_fd=stage_fd)
                    used["replace"] = True
            elif change.action == "add":
                entry = staged[change.name]
                renamed = _rename2(exchange, stage_fd, entry, parent, leaf, RENAME_NOREPLACE)
                if not renamed:
                    os.link(entry, leaf, src_dir_fd=stage_fd, dst_dir_fd=parent, follow_symlinks=False)
                undo.append(("added", parts, parent_id, leaf, (staged_ids[change.name], change.new_sha256)))
                if not renamed:
                    os.unlink(entry, dir_fd=stage_fd)
            else:
                gone = "d%d" % index
                os.rename(leaf, gone, src_dir_fd=parent, dst_dir_fd=stage_fd)
                undo.append(("deleted", parts, parent_id, leaf, gone))
                verify_displaced(gone, change)
        for fd in list(held_parents.values()) + fds:
            os.fsync(fd)
        verify_confined()
        try:
            final = capture_tree(plan.root, exclude=tuple(plan.mount.base.exclude) + (stage,))
        except CaptureRefused as exc:
            raise PublishRefused("host_changed", "post-publish verification failed: %s" % exc.code) from None
        if final.identity != plan.mount.base.identity or final.tree_digest != plan.target_digest:
            raise PublishRefused("host_changed", "the host tree did not match the approved target")
        committed = True
        try:
            for entry in os.listdir(stage_fd):
                os.unlink(entry, dir_fd=stage_fd)
            os.rmdir(stage, dir_fd=root_fd)
            stage_made = False
        except OSError:
            preserve_stage = True
            raise PublishRefused("cleanup_failed", "published; recovery=" + os.path.join(plan.root, stage)) from None
    except BaseException as exc:
        if committed:
            raise
        preserve_stage = True
        failed = (_roll_back(undo, root_fd, stage_fd, dir_flags, held_parents)
                  if root_fd is not None and undo else [])
        preserve_stage = bool(failed)
        if not preserve_stage:
            try:
                if stage_fd is not None:
                    for entry in os.listdir(stage_fd):
                        os.unlink(entry, dir_fd=stage_fd)
                if stage_made and root_fd is not None:
                    os.rmdir(stage, dir_fd=root_fd)
            except OSError:
                pass
        if not isinstance(exc, Exception):
            raise
        code = "rollback_incomplete" if failed else "rolled_back"
        why = exc.code if isinstance(exc, PublishRefused) else type(exc).__name__
        detail = "%s; %s" % (why, ", ".join(failed)) if failed else why
        if preserve_stage:
            detail += "; recovery=" + os.path.join(plan.root, stage)
        raise PublishRefused(code, detail) from None
    finally:
        for fd in reversed(list(held_parents.values())):
            try:
                os.close(fd)
            except OSError:
                pass
        held_parents.clear()
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass
    if used["exchange"]:
        return "exchange"
    return "replace" if used["replace"] else "rename"


def _open_undo_parent(root_fd: int, parts: tuple, expected_id: tuple, dir_flags: int) -> int:
    cur = root_fd
    try:
        for part in parts:
            nxt = os.open(part, dir_flags, dir_fd=cur)
            if cur != root_fd:
                os.close(cur)
            cur = nxt
        info = os.fstat(cur)
        if (info.st_dev, info.st_ino) != expected_id:
            raise OSError(errno.ESTALE, "undo parent changed")
        return cur
    except BaseException:
        if cur != root_fd:
            os.close(cur)
        raise


def _matches_landed(dir_fd: int, name: str, landed_id: tuple, expected_sha: str, read_flags: int) -> bool:
    fd = os.open(name, read_flags, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and (info.st_dev, info.st_ino) == landed_id
                and _sha_of_fd(fd) == expected_sha)
    finally:
        os.close(fd)


def _roll_back(undo, root_fd: int, stage_fd: int, dir_flags: int, held_parents: dict) -> list:
    exchange = _rename2_fn()
    read_flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                  | getattr(os, "O_NONBLOCK", 0))
    failed = []
    for kind, parts, parent_id, leaf, extra in reversed(undo):
        parent = None
        owned = False
        try:
            if not parts:
                parent = root_fd
            elif parts in held_parents:
                parent = held_parents[parts]
            else:
                parent = _open_undo_parent(root_fd, parts, parent_id, dir_flags)
                owned = True
            if kind == "exchanged":
                entry, landed_id, expected_sha = extra
                if not _matches_landed(parent, leaf, landed_id, expected_sha, read_flags):
                    raise OSError(errno.EEXIST, "concurrent replacement")
                if not _rename2(exchange, stage_fd, entry, parent, leaf, RENAME_EXCHANGE):
                    raise OSError(errno.ENOSYS, "exchange")
                if not _matches_landed(stage_fd, entry, landed_id, expected_sha, read_flags):
                    raise OSError(errno.EEXIST, "concurrent replacement")
            elif kind == "displaced":
                entry, mode = extra
                os.chmod(entry, mode, dir_fd=stage_fd)
                os.link(entry, leaf, src_dir_fd=stage_fd, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(entry, dir_fd=stage_fd)
            elif kind == "added":
                landed_id, expected_sha = extra
                if not _matches_landed(parent, leaf, landed_id, expected_sha, read_flags):
                    raise OSError(errno.EEXIST, "concurrent replacement")
                os.unlink(leaf, dir_fd=parent)
            elif kind == "deleted":
                os.link(extra, leaf, src_dir_fd=stage_fd, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(extra, dir_fd=stage_fd)
            elif kind == "mkdir":
                info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode) or (extra is not None and (info.st_dev, info.st_ino) != extra):
                    raise OSError(errno.EEXIST, "directory replaced")
                os.rmdir(leaf, dir_fd=parent)
        except OSError:
            failed.append("%s %s" % (kind, leaf))
        finally:
            if owned and parent is not None:
                os.close(parent)
    return failed


# -- Windows: one file, by path ----------------------------------------------------------------------------------

def _plain(info, path) -> bool:
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    isjunction = getattr(os.path, "isjunction", None)
    return not os.path.islink(path) and not (isjunction is not None and isjunction(path))


def _publish_by_path(plan: PublishPlan, nonce: str) -> str:
    method = None
    try:
        with PathGuard(plan.root) as guard:
            method = _publish_path_guarded(plan, nonce, guard)
    except PublishRefused:
        raise
    except OSError:
        if method is not None:
            raise PublishRefused("cleanup_failed", "published but failed to close path guard") from None
        raise PublishRefused("host_changed", "opened path failed confinement") from None
    return method


def _publish_path_guarded(plan, nonce, guard):
    change, = plan.changes
    flags = getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_CLOEXEC", 0)
    root_info = os.lstat(plan.root)
    if not _plain(root_info, plan.root) or (root_info.st_dev, root_info.st_ino) != plan.mount.base.identity:
        raise PublishRefused("host_changed", "the root is another directory than the one captured")
    parts = names.components(change.name)
    current = plan.root
    made = []
    temp = None
    displaced = None
    try:
        for part in parts[:-1]:
            current = os.path.join(current, part)
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                if change.action != "add":
                    raise PublishRefused("host_changed", "%s lost its directory" % change.name) from None
                os.mkdir(current, STAGE_DIR_MODE)
                made.append(current)
                guard.pin(current)
                continue
            if not _plain(info, current) or not stat.S_ISDIR(info.st_mode):
                raise PublishRefused("host_changed", "%s is not a plain directory" % current)
            guard.pin(current)
        target = os.path.join(current, parts[-1])

        def check_file(path, expected_id=None):
            guard.verify()
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                raise PublishRefused("host_changed", "%s is gone from the host" % change.name) from None
            if not _plain(info, path) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise PublishRefused("host_changed", "%s is no longer a plain file" % change.name)
            fd = os.open(path, os.O_RDONLY | flags)
            try:
                guard.verify_fd(fd)
                held = os.fstat(fd)
                ident = (held.st_dev, held.st_ino)
                same = ident == (info.st_dev, info.st_ino)
                if expected_id is not None and ident != expected_id:
                    same = False
                if not same or _sha_of_fd(fd) != change.old_sha256:
                    raise PublishRefused("host_changed", "%s changed on the host during review" % change.name)
                return ident
            finally:
                os.close(fd)

        def check():
            guard.verify()
            if change.action == "add":
                if os.path.lexists(target):
                    raise PublishRefused("host_changed", "%s appeared on the host" % change.name)
                return None
            return check_file(target)

        def move_without_overwrite(src, dst) -> None:
            if os.name == "nt":
                os.rename(src, dst)
            else:
                os.link(src, dst)
                os.unlink(src)

        expected_id = check()
        if change.action == "delete":
            backup = os.path.join(current, STAGE_PREFIX + nonce + ".bak")
            os.rename(target, backup)
            displaced = backup
            check_file(backup, expected_id)
            os.remove(backup)
            displaced = None
            return "remove"
        candidate = os.path.join(current, STAGE_PREFIX + nonce + ".tmp")
        fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags, STAGE_FILE_MODE)
        temp = candidate
        try:
            guard.verify_fd(fd)
            data = memoryview(plan.blobs[change.new_sha256].data)
            while data:
                data = data[os.write(fd, data):]
            os.fsync(fd)
        finally:
            os.close(fd)
        expected_id = check()
        if change.action == "add":
            move_without_overwrite(temp, target)
            temp = None
            return "replace"
        backup = os.path.join(current, STAGE_PREFIX + nonce + ".bak")
        os.rename(target, backup)
        displaced = backup
        check_file(backup, expected_id)
        move_without_overwrite(temp, target)
        temp = None
        os.remove(backup)
        displaced = None
        return "replace"
    except BaseException as exc:
        restored_err = None
        cleanup_failed = []
        if displaced is not None:
            try:
                if os.name == "nt":
                    os.rename(displaced, target)
                else:
                    os.link(displaced, target)
                    os.unlink(displaced)
                displaced = None
            except OSError as err:
                restored_err = err
        if temp is not None:
            try:
                os.remove(temp)
            except OSError:
                cleanup_failed.append(temp)
        for path in reversed(made):
            try:
                guard.unpin(path)
                os.rmdir(path)
            except OSError:
                cleanup_failed.append(path)
        if not isinstance(exc, Exception):
            raise
        if restored_err is not None:
            raise PublishRefused("rollback_incomplete", "recovery=" + displaced) from None
        if cleanup_failed:
            raise PublishRefused("rollback_incomplete", ", ".join(cleanup_failed)) from None
        if isinstance(exc, PublishRefused):
            raise
        raise PublishRefused("rolled_back", type(exc).__name__) from None
