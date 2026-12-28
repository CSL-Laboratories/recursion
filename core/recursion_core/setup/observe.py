"""What Recursion read of local tool setup, with no secret values in the record.

``recursiond observe`` reports Claude, Codex, Cursor, git and the project instruction
files. Each file row is path, exists, size, sha256, an owner-only flag and a state of
``ok``, ``unknown``, ``absent`` or ``aliased``. Allow-listed keys are the model, the
approval mode, the sandbox mode, and MCP server names. An MCP command contributes only
the program name, the base name of its first word, never the rest of the string.
Environment values, header values and command arguments are not copied. Each of those
strings passes ``value_rule`` first; a value it withholds is the word ``withheld``, and an
approval or sandbox mode outside the product's list is ``unknown``.

Sign-in stores named by ``deny.py`` are never opened, including through a symlink or a
hard link. A settings file is read only when lstat before the open and fstat on the
same descriptor both say one link and the same inode. Anything else is ``aliased``:
no sha256 and no allow-listed field, and no byte was read when the extra link was
already visible. The real path must stay inside the file's own root (the home or the
project) and must not land under a denied directory. ``~/.claude.json`` is not opened
either: it can hold a sign-in beside settings, so a present file is ``unknown``. A
file mode without the owner-read bit (a mode-000 ``config.toml``) is ``unknown``, not
``absent``. Git records whether ``user.name`` and ``user.email`` are present, not
their values. A section header may end with a ``#`` or ``;`` comment. Login is the
exit code of ``claude auth status`` or ``codex login status`` only; the vendor
command's own output is discarded. Cursor's sign-in command is not run: its store
path is not established.

The record is one JSON object, mode 0600, at
``$XDG_STATE_HOME/recursion/observe/record.json`` (``$HOME/.local/state`` when the
variable is unset). A state folder with a ``.`` or ``..`` part is refused before any
directory is made. Missing parents of that default directory are created under the
home, mode 0700. A symlink at any component is refused and nothing is written. Each
writer uses its own temp name and puts the record in place by an atomic replace.
``run`` builds the report and writes nothing. ``command`` writes the record and
prints the record as it stood when the call returned.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import os
import random
import shutil
import stat
import subprocess
import sys
import threading
import time
import tomllib

from recursion_core.setup import _observe_io as _io
from recursion_core.setup import _observe_parsers as _parsers
from recursion_core.setup import _observe_paths as _paths
from recursion_core.setup import value_rule
from recursion_core.setup._observe_io import (
    _NT_KERNEL32,
    _NT_PATH_LOCKS,
    _NT_PATH_LOCKS_GUARD,
    _NT_SHARE_DEADLINE,
    _NT_SHARE_FIRST_SLEEP,
    _NT_SHARE_JITTER,
    _NT_SHARE_MAX_SLEEP,
    _NT_SHARE_RETRIES,
    _NT_SHARE_WINERRORS,
    _POSIX_GETEUID,
    _RECORD_CAP,
    _NtPathLock,
    _extra_flag,
    _is_link,
    _nt_kernel32,
    _nt_lock_key,
    _nt_share_delay,
    _open_pinned_dir,
    _open_record_nt,
    _read_flags,
    _read_record,
    _read_record_fd,
    _require_trusted_chain,
    _retry_nt_sharing,
    _supports_dir_fd,
    _unlink_regular,
    _write_bytes,
    _write_flags,
)
from recursion_core.setup._observe_parsers import (
    _COMMAND_CAP,
    _LOGIN,
    _LOGIN_TIMEOUT_S,
    _NAME_CAP,
    _PARSERS,
    _absolute_path,
    _allow_git,
    _allow_json,
    _allow_mapping,
    _allow_toml,
    _default_runner,
    _emit,
    _exit_code,
    _first_str,
    _git_section,
    _login_env,
    _now,
    _program_name,
    _servers,
    _source,
    _specs,
)
from recursion_core.setup.deny import denied_paths, is_denied
from recursion_core.setup.deny import scope as deny_scope
from recursion_core.setup.open_guard import GateRefused, inside_root, read_regular_file

_MAX_BYTES = 1024 * 1024
_RECORD_NAME = "record.json"


class ObserveRefused(Exception):
    """A refusal before any tool file is opened and before a record is written."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def run(*, home: str, project: str, runner=None) -> dict:
    """Build the report. ``runner`` receives a login argv and returns an exit code."""

    if runner is None:
        runner = _default_runner
    denied_ids = _denied_ids(home)
    sources = []
    for source_id, specs in _specs(home, project):
        files = [_inspect(path, kind, root, home, denied_ids) for path, kind, root in specs]
        sources.append(_source(source_id, files, runner))
    return {"generated_at": _now(), "sources": sources}


def command(out, err=None, *, home=None, project=None, state_home=None, runner=None, environ=None) -> int:
    """Write the owner-only record and print it. Refusals are one JSON object, exit 1.

    ``err`` is accepted so the console script can pass stderr through. Refusals are
    printed on ``out``, the same stream as the other ``recursiond`` commands.
    """

    environ = os.environ if environ is None else environ
    if home is None:
        home = environ.get("HOME") or _passwd_home()
    if project is None:
        project = os.getcwd()
    if state_home is None:
        chosen = environ.get("XDG_STATE_HOME") or ""
        if chosen:
            state_home = chosen
        elif type(home) is str and home:
            state_home = os.path.join(home, ".local", "state")
        else:
            state_home = ""
    if runner is None:
        runner = _default_runner
    try:
        _require(home, project, state_home)
        report = run(home=home, project=project, runner=runner)
        text = _persist(state_home, home, report)
    except ObserveRefused as refused:
        _emit(out, {"code": refused.code, "detail": refused.detail})
        return 1
    except OSError as exc:
        filename = exc.filename
        detail = type(exc).__name__ if not filename else f"{type(exc).__name__}: {filename}"
        _emit(out, {"code": "filesystem_error", "detail": detail})
        return 1
    out.write(text)
    return 0


def _require(home, project, state_home) -> None:
    if type(home) is not str or not os.path.isabs(home):
        raise ObserveRefused("home_unknown", "HOME is not an absolute path, so tool setup was not read")
    if type(project) is not str or not os.path.isabs(project):
        raise ObserveRefused("project_unknown", "the project path is not absolute, so tool setup was not read")
    if type(state_home) is not str or not os.path.isabs(state_home):
        raise ObserveRefused(
            "state_home_unknown",
            "XDG_STATE_HOME is not an absolute path, so no record was written",
        )
    if _paths.has_dot_part(state_home, os):
        raise ObserveRefused(
            "state_home_unknown",
            "XDG_STATE_HOME holds a '.' or '..' part, so no record was written",
        )
    record = os.path.join(state_home, "recursion", "observe", _RECORD_NAME)
    if is_denied(state_home, home) or is_denied(record, home):
        raise ObserveRefused(
            "state_home_unknown",
            "the state folder is a sign-in path, so no record was written",
        )


def _inspect(path: str, kind: str, root: str, home: str, denied_ids: set) -> dict:
    # One deny scope per file: the denied entries are read once for this file's checks (here and in
    # read_regular_file) and never across files, so a login runner, which runs between one source's files and
    # the next source's and may create or retarget a sign-in store, is never behind a kept answer.
    with deny_scope():
        return _inspect_file(path, kind, root, home, denied_ids)


def _inspect_file(path: str, kind: str, root: str, home: str, denied_ids: set) -> dict:
    row = {
        "exists": False,
        "owner_only": None,
        "path": path,
        "sha256": None,
        "size": None,
        "state": "absent",
    }
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return row
    except OSError:
        row["state"] = "unknown"
        row["detail"] = "unreadable"
        return row
    row["exists"] = True
    row["size"] = info.st_size
    row["owner_only"] = (stat.S_IMODE(info.st_mode) & 0o077) == 0
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        row["state"] = "unknown"
        row["detail"] = "not_followed" if stat.S_ISLNK(info.st_mode) else "unreadable"
        return row
    # One link, visible before the open. Any other hard link is not read.
    if info.st_nlink != 1:
        row["state"] = "aliased"
        return row
    if (info.st_dev, info.st_ino) in denied_ids or _path_blocked(path, root, home):
        row["state"] = "unknown"
        row["detail"] = "not_opened"
        return row
    # No owner-read bit covers mode 000. Size is already known from lstat; do not open.
    if kind == "sealed" or (info.st_mode & 0o400) == 0 or info.st_size > _MAX_BYTES:
        row["state"] = "unknown"
        row["detail"] = "not_opened" if kind == "sealed" else "unreadable"
        return row
    try:
        data = read_regular_file(
            path, root=root, home=home,
            max_bytes=_MAX_BYTES, denied_ids=denied_ids,
        )
    except GateRefused as refused:
        if refused.reason == "aliased":
            row["state"] = "aliased"
            return row
        row["state"] = "unknown"
        if refused.reason in {"not_owner", "world_writable", "group_writable"}:
            row["detail"] = refused.reason
            return row
        row["detail"] = "not_followed" if refused.reason == "not_followed" else (
            "not_opened" if refused.reason in {
                "outside", "denied", "posix", "platform_unsupported",
            } else "unreadable"
        )
        return row
    except (KeyboardInterrupt, SystemExit):
        raise
    row["sha256"] = hashlib.sha256(data).hexdigest()
    if kind == "hash":
        row["state"] = "ok"
        return row
    try:
        allow = _PARSERS[kind](data)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        allow = None
    if allow is None:
        row["state"] = "unknown"
        row["detail"] = "could_not_be_read"
        return row
    row["allow"] = allow
    row["state"] = "ok"
    return row


def _text_under(path: str, root: str) -> bool:
    return _paths.text_under(path, root, os)


def _path_blocked(path: str, root: str, home: str) -> bool:
    """True when the real path leaves its root or lands on a denied path.

    The open itself repeats this in ``read_regular_file``. This early check
    keeps the row from treating that path as readable.
    """

    if is_denied(path, home):
        return True
    if not inside_root(path, root):
        return True
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return True
    if is_denied(real, home):
        return True
    for denied in denied_paths(home):
        try:
            target = os.path.realpath(denied)
        except (OSError, ValueError):
            continue
        if real == target or real.startswith(target if target.endswith(os.sep) else target + os.sep):
            return True
    return False


def _denied_ids(home: str) -> set:
    found = set()
    if type(home) is not str or not home:
        return found
    for path in denied_paths(home):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        found.add((info.st_dev, info.st_ino))
    return found


def _persist(state_home: str, home: str, report: dict) -> str:
    directory = os.path.join(state_home, "recursion", "observe")
    path = os.path.join(directory, _RECORD_NAME)
    if is_denied(path, home) or is_denied(directory, home):
        raise ObserveRefused("state_home_unknown", "the state folder is a sign-in path, so no record was written")
    if os.path.islink(state_home):
        raise OSError(errno.ELOOP, "link", state_home)
    base = home if _text_under(state_home, home) else state_home
    dir_fd = None
    if _supports_dir_fd():
        dir_fd = _open_pinned_dir(state_home, home=home, base=base)
    else:
        _ensure_dir(state_home, home=home, tighten=False, base=base)
        _ensure_dir(os.path.join(state_home, "recursion"), home=home, tighten=False, base=base)
        _ensure_dir(directory, home=home, tighten=True, base=base)
    try:
        body = {
            "code": "ok",
            "generated_at": report["generated_at"],
            "record": path,
            "sources": report["sources"],
        }
        raw = (json.dumps(body, sort_keys=True) + "\n").encode("ascii")
        if len(raw) > _RECORD_CAP:
            raise OSError(errno.EFBIG, "file is too large", path)
        _write_bytes(path, raw, dir_fd=dir_fd)
        return _read_record(path, dir_fd=dir_fd)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def _ensure_dir(path: str, *, home: str, tighten: bool, base: str | None = None) -> None:
    _refuse_linked_component(path, base=base)
    # One lstat tells a link, a folder and anything else apart in the same look, so a folder
    # another caller makes meanwhile is never taken for something that is not a folder.
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    if info is not None:
        _refuse_unless_dir(path, info)
        if tighten:
            os.chmod(path, 0o700)
        return
    parent = os.path.dirname(path)
    parent_at_or_above_base = (
        base is not None
        and (_paths.same_norm_path(parent, base, os) or not _text_under(parent, base))
    )
    parent_ok = os.path.isdir(parent) if parent_at_or_above_base else _real_dir(parent)
    if parent and parent != path and not parent_ok:
        # Missing parents are created only under the home, mode 0700.
        if not _text_under(parent, home):
            raise FileNotFoundError(errno.ENOENT, "missing parent", path)
        _ensure_dir(parent, home=home, tighten=False, base=base)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError as exc:
        # The other caller made something here first. One lstat judges it: only a folder that
        # is no link is used; a symlink is still refused.
        try:
            info = os.lstat(path)
        except OSError:
            raise exc from None
        _refuse_unless_dir(path, info, cause=exc)
    os.chmod(path, 0o700)


_refuse_unless_dir = _paths.refuse_unless_dir


def _real_dir(path: str) -> bool:
    return _paths.real_dir(path, os)


def _refuse_linked_component(path: str, *, base: str | None = None) -> None:
    _paths.refuse_linked_component(path, base=base, os_mod=os)


def _passwd_home() -> str:
    try:
        import pwd
    except ImportError:
        return ""
    if not hasattr(os, "geteuid"):
        return ""
    try:
        return pwd.getpwuid(os.geteuid()).pw_dir
    except (KeyError, OSError):
        return ""


__all__ = (
    "ObserveRefused",
    "command",
    "run",
)
