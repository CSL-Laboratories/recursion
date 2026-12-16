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
import sys
import shutil
import stat
import subprocess
import threading
import time
import tomllib

from recursion_core.setup import value_rule
from recursion_core.setup.deny import denied_paths, is_denied
from recursion_core.setup.deny import scope as deny_scope
from recursion_core.setup.open_guard import GateRefused, inside_root, read_regular_file

_MAX_BYTES = 1024 * 1024
_RECORD_CAP = 1024 * 1024
_NAME_CAP = 200
_COMMAND_CAP = 1024
_LOGIN_TIMEOUT_S = 5
_LOGIN = {
    "claude": ["claude", "auth", "status"],
    "codex": ["codex", "login", "status"],
}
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
    # Fold Windows alternate separators without erasing the dot components being checked.
    if any(part in {".", ".."} for part in os.path.normcase(state_home).split(os.sep)):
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


def _specs(home: str, project: str):
    return (
        ("claude", (
            (os.path.join(home, ".claude", "settings.json"), "json", home),
            (os.path.join(home, ".claude.json"), "sealed", home),
            (os.path.join(project, ".claude", "settings.json"), "json", project),
        )),
        ("codex", (
            (os.path.join(home, ".codex", "config.toml"), "toml", home),
        )),
        ("cursor", (
            (os.path.join(home, ".cursor", "mcp.json"), "json", home),
            (os.path.join(project, ".cursor", "mcp.json"), "json", project),
        )),
        ("git", (
            (os.path.join(home, ".gitconfig"), "git", home),
            (os.path.join(home, ".config", "git", "config"), "git", home),
            (os.path.join(project, ".git", "config"), "git", project),
        )),
        ("project", (
            (os.path.join(project, "AGENTS.md"), "hash", project),
            (os.path.join(project, "CLAUDE.md"), "hash", project),
        )),
    )


def _source(source_id: str, files: list, runner) -> dict:
    body = {"files": files, "id": source_id}
    argv = _LOGIN.get(source_id)
    if argv is not None:
        body["login_exit_code"] = _exit_code(runner, argv)
    return body


def _exit_code(runner, argv: list):
    try:
        code = runner(list(argv))
    except (KeyboardInterrupt, SystemExit, AssertionError):
        raise
    except Exception:
        return None
    if type(code) is not int:
        return None
    return code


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
    if type(path) is not str or type(root) is not str or not root:
        return False
    path = os.path.normcase(os.path.normpath(path))
    root = os.path.normcase(os.path.normpath(root))
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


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


def _allow_json(data: bytes):
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if type(parsed) is not dict:
        return None
    return _allow_mapping(parsed)


def _allow_toml(data: bytes):
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    if type(parsed) is not dict:
        return None
    return _allow_mapping(parsed)


def _allow_mapping(parsed: dict) -> dict:
    allow = {}
    model = parsed.get("model")
    if type(model) is str and model:
        others = value_rule.model_others(parsed, model)
        allow["model"] = value_rule.model_value(model, others)
    approval = _first_str(parsed, ("approval_policy", "approval_mode", "approval"))
    if approval is not None:
        allow["approval"] = value_rule.mode_value(approval, value_rule.APPROVAL_WORDS)
    sandbox = _first_str(parsed, ("sandbox_mode", "sandbox"))
    if sandbox is not None:
        allow["sandbox"] = value_rule.mode_value(sandbox, value_rule.SANDBOX_WORDS)
    servers = _servers(parsed.get("mcpServers"))
    if not servers:
        servers = _servers(parsed.get("mcp_servers"))
    allow["mcp_servers"] = servers
    return allow


def _servers(raw) -> list:
    if type(raw) is not dict:
        return []
    rows = []
    for name in sorted(raw, key=str):
        if type(name) is not str or not name or len(name) > _NAME_CAP:
            continue
        command = None
        cfg = raw[name]
        if type(cfg) is dict:
            command = _program_name(cfg.get("command"))
        if command is not None:
            command = value_rule.name_value(command)
        rows.append({"command": command, "name": value_rule.name_value(name)})
    return rows


def _program_name(raw) -> str | None:
    """Base name of the command's first word. The rest of the string is not kept."""

    if type(raw) is not str or not raw or len(raw) > _COMMAND_CAP:
        return None
    parts = raw.split(None, 1)
    if not parts:
        return None
    name = parts[0].replace("\\", "/").rsplit("/", 1)[-1]
    if not name or name in {".", ".."} or len(name) > _NAME_CAP:
        return None
    return name


def _first_str(mapping: dict, keys: tuple) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if type(value) is str and value and len(value) <= _NAME_CAP:
            return value
    return None


def _allow_git(data: bytes):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    section = ""
    name_present = False
    email_present = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        header = _git_section(stripped)
        if header is not None:
            section = header
            continue
        if section != "user" or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip().lower()
        if key == "name":
            name_present = True
        elif key == "email":
            email_present = True
    return {"user_email_present": email_present, "user_name_present": name_present}


def _git_section(stripped: str) -> str | None:
    """Section name, or None. A header may end with a ``#`` or ``;`` comment."""

    if not stripped.startswith("["):
        return None
    quoted = False
    escaped = False
    end = None
    for index, char in enumerate(stripped):
        if quoted:
            if escaped:
                escaped = False
                continue
            if char == "\\":
                escaped = True
                continue
            if char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
            continue
        if char == "]":
            end = index
            break
    if end is None:
        return None
    rest = stripped[end + 1:].strip()
    if rest and not rest.startswith("#") and not rest.startswith(";"):
        return None
    header = stripped[1:end].strip().lower()
    if not header:
        return None
    return header.split(None, 1)[0].split(".", 1)[0]


_PARSERS = {"json": _allow_json, "toml": _allow_toml, "git": _allow_git}


def _default_runner(argv: list) -> int:
    wanted = tuple(argv)
    if wanted not in {("claude", "auth", "status"), ("codex", "login", "status")}:
        raise OSError(errno.EINVAL, "not a login status command")
    search = _absolute_path(os.environ.get("PATH", os.defpath))
    binary = shutil.which(wanted[0], path=search) if search else None
    if not binary or not os.path.isabs(binary):
        raise FileNotFoundError(wanted[0])
    try:
        done = subprocess.run(
            [binary, *wanted[1:]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_LOGIN_TIMEOUT_S,
            check=False,
            shell=False,
            env=_login_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(wanted[0]) from exc
    return int(done.returncode)


def _login_env() -> dict:
    kept = {}
    for name in ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "USER", "LOGNAME", "TZ"):
        value = os.environ.get(name)
        if type(value) is str:
            kept[name] = _absolute_path(value) if name == "PATH" else value
    return kept


def _absolute_path(value: str) -> str:
    """PATH without its empty and relative entries: for shutil.which and execvp those name the current folder."""
    return os.pathsep.join(entry for entry in value.split(os.pathsep) if entry and os.path.isabs(entry))


def _extra_flag(name: str) -> int:
    value = getattr(os, name, 0)
    return value if isinstance(value, int) and value else 0


def _supports_dir_fd() -> bool:
    if os.name != "posix":
        return False
    if not (_extra_flag("O_DIRECTORY") and _extra_flag("O_NOFOLLOW")):
        return False
    supported = getattr(os, "supports_dir_fd", set())
    follow_supported = getattr(os, "supports_follow_symlinks", set())
    return (
        os.open in supported
        and os.mkdir in supported
        and os.rename in supported
        and os.unlink in supported
        and os.stat in supported
        and os.stat in follow_supported
    )


_POSIX_GETEUID = os.geteuid if hasattr(os, "geteuid") else None


def _require_trusted_chain(path: str) -> None:
    trusted = (0, _POSIX_GETEUID())
    names = [name for name in os.path.abspath(path).split("/") if name]
    current, links = "/", 0
    while True:
        info = os.lstat(current)
        if info.st_uid not in trusted or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise PermissionError(errno.EACCES, "a folder above the state folder is not trusted", current)
        if not names:
            return
        candidate = os.path.join(current, names.pop(0))
        info = os.lstat(candidate)
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if info.st_uid not in trusted or links > 40:
                raise PermissionError(errno.EACCES, "a link above the state folder is not trusted", candidate)
            target = os.readlink(candidate)
            if target.startswith("/"):
                current = "/"
            names[:0] = [part for part in target.split("/") if part]
            continue
        current = candidate


def _open_pinned_dir(state_home: str, *, home: str, base: str) -> int:
    """Walk from the canonicalized trusted base into ``observe`` and return its pinned fd."""

    dir_flags = (
        os.O_RDONLY
        | _extra_flag("O_DIRECTORY")
        | _extra_flag("O_NOFOLLOW")
        | _extra_flag("O_CLOEXEC")
    )
    norm_state = os.path.abspath(state_home)
    if _text_under(state_home, home):
        norm_home = os.path.abspath(home)
        anchor = os.path.realpath(norm_home)
        rel = os.path.relpath(norm_state, norm_home)
        state_parts = [] if rel == "." else [p for p in rel.split(os.sep) if p]
        steps = [(p, False) for p in state_parts] + [("recursion", False), ("observe", True)]
    elif norm_state == os.sep:
        anchor = os.sep
        steps = [("recursion", False), ("observe", True)]
    else:
        parent = os.path.dirname(norm_state)
        leaf = os.path.basename(norm_state)
        _require_trusted_chain(parent)
        anchor = os.path.realpath(parent)
        steps = [(leaf, False), ("recursion", False), ("observe", True)]

    cur = os.open(anchor, dir_flags)
    try:
        for part, tighten in steps:
            created = False
            try:
                nxt = os.open(part, dir_flags, dir_fd=cur)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur)
                    created = True
                except FileExistsError:
                    created = False
                nxt = os.open(part, dir_flags, dir_fd=cur)
            if os.fstat(nxt).st_uid != _POSIX_GETEUID():
                os.close(nxt)
                raise PermissionError(errno.EPERM, "not this user's folder", part)
            try:
                if created or tighten:
                    os.fchmod(nxt, 0o700)
            except BaseException:
                os.close(nxt)
                raise
            os.close(cur)
            cur = nxt
        return cur
    except BaseException:
        os.close(cur)
        raise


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
        text = json.dumps(body, sort_keys=True) + "\n"
        _write_bytes(path, text.encode("ascii"), dir_fd=dir_fd)
        # What this call returns is the record as it stood after the replace.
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
        and (os.path.normcase(os.path.normpath(parent)) == os.path.normcase(os.path.normpath(base))
             or not _text_under(parent, base))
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


def _refuse_unless_dir(path: str, info: os.stat_result, *, cause: BaseException | None = None) -> None:
    if stat.S_ISLNK(info.st_mode):
        raise OSError(errno.ELOOP, "link", path) from cause
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, "not a directory", path) from cause


def _real_dir(path: str) -> bool:
    return os.path.isdir(path) and not os.path.islink(path)


def _refuse_linked_component(path: str, *, base: str | None = None) -> None:
    """Refuse when any existing component of ``path`` below ``base`` is a symlink."""

    norm_path = os.path.abspath(path)
    if base is not None and _text_under(norm_path, os.path.abspath(base)):
        norm_base = os.path.abspath(base)
        current = os.path.realpath(norm_base)
        rel = os.path.relpath(norm_path, norm_base)
        parts = [] if rel == "." else [part for part in rel.split(os.sep) if part]
    else:
        drive, rest = os.path.splitdrive(norm_path)
        current = drive + os.sep
        parts = [part for part in rest.split(os.sep) if part]
    for part in parts:
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise OSError(errno.ELOOP, "link", current)
        if not os.path.lexists(current):
            return


def _is_link(target: str, *, dir_fd: int | None) -> bool:
    try:
        info = (
            os.lstat(target)
            if dir_fd is None
            else os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        )
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode)


_NT_SHARE_RETRIES = 30
_NT_SHARE_WINERRORS = (5, 32)  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
_NT_SHARE_FIRST_SLEEP = 0.002
_NT_SHARE_MAX_SLEEP = 0.06
_NT_SHARE_JITTER = 0.25
_NT_SHARE_DEADLINE = 4.0


def _nt_share_delay(attempt: int) -> float:
    """Sleep after failed attempt ``attempt`` (0 based): doubling from 2 ms, capped, plus up to 25% jitter.

    Without jitter the 29 sleeps of a full run add up to 1.502 s; with the most jitter, 1.8775 s.
    """

    base = min(_NT_SHARE_FIRST_SLEEP * 2**attempt, _NT_SHARE_MAX_SLEEP)
    return base * (1.0 + _NT_SHARE_JITTER * random.random())


def _retry_nt_sharing(action, *, before=None):
    """Run ``action``; on Windows retry briefly while another caller holds the file.

    NTFS refuses a replace, chmod or open of a file another handle has open with
    ``PermissionError`` and winerror 5 or 32. Only that error is retried, only when
    ``os.name`` is ``"nt"``, up to ``_NT_SHARE_RETRIES`` attempts, sleeping
    ``_nt_share_delay`` between them, and never sleeping past ``_NT_SHARE_DEADLINE``
    seconds (``time.monotonic``) from the first attempt. On Windows ``before``
    runs ahead of every attempt, so a symlink put in place meanwhile is refused, never
    followed. Any other error is raised on the first attempt. Elsewhere ``action`` runs
    once, with no check added, no retry and no sleep.
    """

    if os.name != "nt":
        return action()
    deadline = time.monotonic() + _NT_SHARE_DEADLINE
    attempt = 0
    while True:
        if before is not None:
            before()
        try:
            return action()
        except PermissionError as exc:
            if (
                getattr(exc, "winerror", None) not in _NT_SHARE_WINERRORS
                or attempt + 1 >= _NT_SHARE_RETRIES
            ):
                raise
            delay = _nt_share_delay(attempt)
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        attempt += 1


_NT_PATH_LOCKS_GUARD = threading.Lock()
_NT_PATH_LOCKS: dict[str, list] = {}


def _nt_lock_key(path: str) -> str:
    full = path if os.path.isabs(path) else os.path.abspath(path)
    return os.path.normcase(os.path.normpath(full)).lower()


class _NtPathLock:
    """Serialize in-process Windows replace, chmod and read calls on the same record path."""

    __slots__ = ("_key", "_entry")

    def __init__(self, path: str) -> None:
        self._key = _nt_lock_key(path) if os.name == "nt" else None
        self._entry = None

    def __enter__(self) -> None:
        key = self._key
        if key is None:
            return
        with _NT_PATH_LOCKS_GUARD:
            entry = _NT_PATH_LOCKS.get(key)
            if entry is None:
                entry = [threading.RLock(), 0]
                _NT_PATH_LOCKS[key] = entry
            entry[1] += 1
            self._entry = entry
        try:
            entry[0].acquire()
        except BaseException:
            self._release_ref()
            raise

    def __exit__(self, exc_type, exc, tb) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            entry[0].release()
        finally:
            self._release_ref()

    def _release_ref(self) -> None:
        key = self._key
        entry = self._entry
        self._entry = None
        if key is None or entry is None:
            return
        with _NT_PATH_LOCKS_GUARD:
            entry[1] -= 1
            if entry[1] == 0 and _NT_PATH_LOCKS.get(key) is entry:
                del _NT_PATH_LOCKS[key]


_NT_KERNEL32 = None


def _nt_kernel32():
    """Lazily bind ``kernel32`` ``SetLastError``/``GetLastError`` on real Windows, None elsewhere."""

    global _NT_KERNEL32
    if _NT_KERNEL32 is None and sys.platform == "win32":
        import ctypes

        windll = getattr(ctypes, "WinDLL", None)
        if windll is None:
            return None
        dll = windll("kernel32", use_last_error=False)
        dll.SetLastError.argtypes = [ctypes.c_uint32]
        dll.SetLastError.restype = None
        dll.GetLastError.argtypes = []
        dll.GetLastError.restype = ctypes.c_uint32
        _NT_KERNEL32 = dll
    return _NT_KERNEL32


def _open_record_nt(target_ref: str, flags: int) -> int:
    """Open ``target_ref`` via ``os.open``, preserving the Win32 error code dropped by the Windows CRT.

    On Windows ``os.open`` calls UCRT ``_wopen``, which reports ``ERROR_SHARING_VIOLATION`` (32) and
    ``ERROR_ACCESS_DENIED`` (5) as ``PermissionError(errno.EACCES)`` with ``winerror=None`` while
    leaving the thread-local Win32 last error set. Attaching that code lets ``_retry_nt_sharing``
    retry real sharing violations without retrying non-sharing ``PermissionError`` failures.
    """

    kernel32 = _nt_kernel32()
    if kernel32 is not None:
        kernel32.SetLastError(0)
    try:
        return os.open(target_ref, flags)
    except PermissionError as exc:
        if getattr(exc, "winerror", None) is None and kernel32 is not None:
            code = int(kernel32.GetLastError())
            if code:
                exc.winerror = code
        raise


def _unlink_regular(target: str, *, dir_fd: int | None) -> None:
    try:
        info = (
            os.lstat(target)
            if dir_fd is None
            else os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        )
    except FileNotFoundError:
        return
    if not stat.S_ISLNK(info.st_mode):
        if dir_fd is None:
            os.unlink(target)
        else:
            os.unlink(target, dir_fd=dir_fd)


def _write_flags() -> int:
    return (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | _extra_flag("O_CLOEXEC")
        | _extra_flag("O_NOINHERIT")
        | _extra_flag("O_BINARY")
        | _extra_flag("O_NOFOLLOW")
    )


def _write_bytes(path: str, blob: bytes, *, dir_fd: int | None = None) -> None:
    name = os.path.basename(path)
    target_ref = name if dir_fd is not None else path
    if _is_link(target_ref, dir_fd=dir_fd):
        raise OSError(errno.ELOOP, "link", path)
    directory = os.path.dirname(path)
    flags = _write_flags()
    fd = None
    tmp_ref = None
    for _attempt in range(16):
        tmp_name = f".{name}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
        candidate = tmp_name if dir_fd is not None else os.path.join(directory, tmp_name)
        if _is_link(candidate, dir_fd=dir_fd):
            continue
        try:
            fd = (
                os.open(candidate, flags, 0o600)
                if dir_fd is None
                else os.open(candidate, flags, 0o600, dir_fd=dir_fd)
            )
            tmp_ref = candidate
            break
        except FileExistsError:
            fd = None
            continue
    if fd is None or tmp_ref is None:
        raise OSError(errno.EEXIST, "temp name", path)

    def check_not_link() -> None:
        if _is_link(target_ref, dir_fd=None):
            raise OSError(errno.ELOOP, "link", path)

    replaced = False
    try:
        try:
            view = memoryview(blob)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write", tmp_ref)
                view = view[written:]
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            else:
                os.chmod(tmp_ref, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        if dir_fd is None:
            with _NtPathLock(path):
                if _is_link(target_ref, dir_fd=None):
                    raise OSError(errno.ELOOP, "link", path)
                _retry_nt_sharing(lambda: os.replace(tmp_ref, target_ref), before=check_not_link)
                replaced = True
                if not os.path.islink(path):
                    _retry_nt_sharing(lambda: os.chmod(path, 0o600), before=check_not_link)
        else:
            if _is_link(target_ref, dir_fd=dir_fd):
                raise OSError(errno.ELOOP, "link", path)
            os.replace(tmp_ref, target_ref, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            os.fsync(dir_fd)
    except BaseException:
        if not replaced:
            _unlink_regular(tmp_ref, dir_fd=dir_fd)
        raise


def _read_flags() -> int:
    return (
        os.O_RDONLY
        | _extra_flag("O_CLOEXEC")
        | _extra_flag("O_NOINHERIT")
        | _extra_flag("O_BINARY")
        | _extra_flag("O_NOFOLLOW")
    )


def _read_record(path: str, *, dir_fd: int | None = None) -> str:
    """The record bytes now at ``path``. A symlink is refused, not followed."""

    target_ref = os.path.basename(path) if dir_fd is not None else path
    if _is_link(target_ref, dir_fd=dir_fd):
        raise OSError(errno.ELOOP, "link", path)
    flags = _read_flags()
    if dir_fd is None:

        def check_not_link() -> None:
            if _is_link(target_ref, dir_fd=None):
                raise OSError(errno.ELOOP, "link", path)

        with _NtPathLock(path):
            fd = _retry_nt_sharing(lambda: _open_record_nt(target_ref, flags), before=check_not_link)
            return _read_record_fd(fd, path)
    fd = os.open(target_ref, flags, dir_fd=dir_fd)
    return _read_record_fd(fd, path)


def _read_record_fd(fd: int, path: str) -> str:
    try:
        chunks = []
        total = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            total += len(block)
            if total > _RECORD_CAP:
                raise OSError(errno.EFBIG, "file is too large", path)
            chunks.append(block)
        try:
            return b"".join(chunks).decode("ascii")
        except UnicodeDecodeError:
            raise OSError(errno.EINVAL, "record", path) from None
    finally:
        os.close(fd)


def _now() -> str:
    moment = dt.datetime.now(dt.timezone.utc)
    millis = moment.microsecond // 1000
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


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


def _emit(out, payload: dict) -> None:
    print(json.dumps(payload, sort_keys=True), file=out)
