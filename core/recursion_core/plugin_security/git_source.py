"""Fetch one plugin file from a local bare git repository.

This is the first code in recursion that fetches a plugin. It uses the git
program already on the machine and no other package. The repository argument
is a directory path. An address with a scheme, or a ``git@`` path, is refused
before git is started.

What this refuses, before any byte is returned for the profile:

- a branch name, a tag name, or any commit that is not 40 lowercase hex
- a path that is absolute or contains ``..``
- a symbolic link whose target leaves the tree, and a symbolic link at the file
- an install script in the tree, or a manifest that names one

The scratch directory is mode 0700 and is removed on success and on failure,
once every git process of the fetch is proven ended. When that cannot be
proven, the scratch is kept and the refusal names it.
Nothing in the fetched tree is executed. The file bytes are the git object,
read with ``git cat-file``. The work tree is not checked out, so a filter or
a hook in the tree has nothing to run. The scratch repository's HEAD is the
named commit, and a mismatch is refused.

Every git child is started and read by ``_run``. It reads each stream in
chunks and stops reading the moment a stream passes its cap, so the memory a
child can take is its cap plus one chunk, whatever it writes. One deadline
covers the read and the child's exit. On every way out of ``_run`` (a cap,
the deadline, an error, an interrupt, and the normal end) the child's whole
process group is killed, the child is reaped, and no member of the group may
be left before ``_run`` returns or raises.
"""

from __future__ import annotations

import contextvars
import hashlib
import io
import math
import os
from pathlib import Path
import posixpath
import re
import secrets
import select
import selectors
import shlex
import signal
import stat
import subprocess
import time

__all__ = ["SourceRefused", "fetch_plugin_source"]

_GIT = "/usr/bin/git"
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_ABS = re.compile(r"/[A-Za-z0-9._/-]+")
_INSTALL_SCRIPT_NAMES = frozenset({
    "install", "install.sh", "install.py", "install.bash", "install.cmd",
    "setup.sh", "setup.py", "setup.bash",
})
# Each figure below becomes a row of the person's settings file, with this value as
# its shipped default (the row name is in the comment). Until then it is this one
# named value, and fetch_plugin_source takes it as a keyword argument.
_READ_CHUNK_BYTES = 32768  # git_source.read_chunk_bytes: one read of a child's pipe
_MAX_LISTING = 2 * 1024 * 1024  # git_source.max_listing_bytes: a child's stdout
_MAX_STDERR = 64 * 1024  # git_source.max_stderr_bytes: a child's stderr
_MAX_BLOB = 8 * 1024 * 1024  # git_source.max_blob_bytes: the plugin file
_CHILD_DEADLINE_S = 30  # git_source.child_deadline_s: the read and the child's exit together
_REAP_WAIT_S = 5  # git_source.reap_wait_s: the reap and the proof that the group is empty
_REAP_POLL_S = 0.01  # git_source.reap_poll_s: the step of that proof
# Values still to settle: whether a person should set them is open.
_MAX_SYMLINK_TARGET = 4096  # the bytes of a symbolic link's target that are read
_MAX_PATH_CHARS = 512  # the characters of the plugin file's path


class SourceRefused(Exception):
    """The fetch did not return bytes. ``code`` is stable.

    ``detail`` says what stopped the fetch and what to do next, where the code
    alone does not. ``kept`` is a folder the fetch kept in place, or None.
    """

    def __init__(self, code: str, detail: str = "", *, kept: Path | None = None) -> None:
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.kept = kept


class _Figures:
    """The figures of one fetch, and whether a git child's end was left unproven."""

    __slots__ = ("read_chunk_bytes", "max_listing_bytes", "max_stderr_bytes", "max_blob_bytes",
                 "child_deadline_s", "reap_wait_s", "reap_poll_s", "unended")

    def __init__(self, read_chunk_bytes, max_listing_bytes, max_stderr_bytes, max_blob_bytes,
                 child_deadline_s, reap_wait_s, reap_poll_s) -> None:
        self.read_chunk_bytes = _whole("read_chunk_bytes", read_chunk_bytes, 1)
        self.max_listing_bytes = _whole("max_listing_bytes", max_listing_bytes, 0)
        self.max_stderr_bytes = _whole("max_stderr_bytes", max_stderr_bytes, 0)
        self.max_blob_bytes = _whole("max_blob_bytes", max_blob_bytes, 0)
        self.child_deadline_s = _seconds("child_deadline_s", child_deadline_s)
        self.reap_wait_s = _seconds("reap_wait_s", reap_wait_s)
        self.reap_poll_s = _seconds("reap_poll_s", reap_poll_s)
        self.unended = None


def _whole(name: str, value: object, least: int) -> int:
    if type(value) is not int or value < least:
        raise ValueError(f"git_source.{name} must be a whole number of {least} or more, not {value!r}")
    return value


def _seconds(name: str, value: object) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"git_source.{name} must be a number of seconds, 0 or more, not {value!r}")
    return value


_FIGURES: contextvars.ContextVar = contextvars.ContextVar("git_source_figures", default=None)


def _figures() -> _Figures:
    """The figures of the fetch this thread runs; the named values when there is none."""
    current = _FIGURES.get()
    if current is not None:
        return current
    return _Figures(_READ_CHUNK_BYTES, _MAX_LISTING, _MAX_STDERR, _MAX_BLOB,
                    _CHILD_DEADLINE_S, _REAP_WAIT_S, _REAP_POLL_S)


def fetch_plugin_source(repository: str, commit: str, path: str, *, expected_sha256: str,
                        install_scripts: tuple = (), read_chunk_bytes: int = _READ_CHUNK_BYTES,
                        max_listing_bytes: int = _MAX_LISTING, max_stderr_bytes: int = _MAX_STDERR,
                        max_blob_bytes: int = _MAX_BLOB, child_deadline_s: float = _CHILD_DEADLINE_S,
                        reap_wait_s: float = _REAP_WAIT_S, reap_poll_s: float = _REAP_POLL_S) -> bytes:
    """Return the file at ``commit``:``path`` after every check, or refuse.

    ``expected_sha256`` is the digest the profile would store. A different
    byte, including a one-byte change, refuses and returns nothing.

    The other keyword arguments are the figures of the git children, each
    named after the setting it becomes. A value that is not a number of the
    right kind raises ``ValueError`` naming the setting.
    """
    if install_scripts:
        raise SourceRefused("source_install_script")
    _require_commit(commit)
    _require_path(path)
    bare = _require_local(repository)
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise SourceRefused("source_digest_mismatch")
    figures = _Figures(read_chunk_bytes, max_listing_bytes, max_stderr_bytes, max_blob_bytes,
                       child_deadline_s, reap_wait_s, reap_poll_s)
    token = _FIGURES.set(figures)
    try:
        scratch = _make_scratch()
        fetched = False
        try:
            blob = _fetch(scratch, bare, commit, path, expected_sha256, install_scripts)
            fetched = True
        finally:
            # A scratch where a git process may still run is kept, never removed.
            if figures.unended is None:
                # A removal that fails while a refusal is being raised never replaces it.
                try:
                    _remove_tree(scratch)
                except OSError:
                    if fetched:
                        raise SourceRefused("source_unavailable") from None
    finally:
        _FIGURES.reset(token)
    return blob


def _require_commit(commit: object) -> None:
    """A full commit id only. A branch, a tag and a short id are the same refusal."""
    if type(commit) is not str or _COMMIT.fullmatch(commit) is None:
        raise SourceRefused("source_commit_refused")


def _require_path(path: object) -> None:
    if (type(path) is not str or not path or len(path) > _MAX_PATH_CHARS or "\\" in path
            or path.startswith("/")):
        raise SourceRefused("source_path_escapes")
    parts = path.split("/")
    if any(_SEGMENT.fullmatch(part) is None or part in (".", "..") for part in parts):
        raise SourceRefused("source_path_escapes")


def _require_local(repository: object) -> Path:
    if type(repository) is not str or not repository or "\x00" in repository or "\n" in repository:
        raise SourceRefused("source_not_local")
    lowered = repository.lower()
    if ("://" in repository or lowered.startswith("git@") or lowered.startswith("ssh:")
            or lowered.startswith("http:") or lowered.startswith("https:")):
        raise SourceRefused("source_network_refused")
    if (not repository.startswith("/") or repository.startswith("-") or _ABS.fullmatch(repository) is None
            or "/../" in repository + "/" or "/./" in repository + "/"):
        raise SourceRefused("source_not_local")
    current = Path("/")
    for part in repository.split("/")[1:]:
        if part in ("", ".", ".."):
            raise SourceRefused("source_not_local")
        current = current / part
        if current.is_symlink():
            raise SourceRefused("source_not_local")
        if not current.exists():
            raise SourceRefused("source_unavailable")
    if not current.is_dir():
        raise SourceRefused("source_unavailable")
    return current


def _make_scratch() -> Path:
    raw = os.environ.get("TMPDIR") or "/tmp"
    parent = Path(raw)
    if parent.is_symlink() or not parent.is_dir():
        raise SourceRefused("source_unavailable")
    path = parent / f"plugin-fetch-{secrets.token_hex(8)}"
    try:
        os.mkdir(path, 0o700)
    except OSError:
        raise SourceRefused("source_unavailable") from None
    try:
        os.chmod(path, 0o700)
        for name in ("home", "hooks", "template", "tmp", "repo"):
            child = path / name
            os.mkdir(child, 0o700)
            os.chmod(child, 0o700)
    except OSError:
        try:
            _remove_tree(path)
        except OSError:
            pass
        raise SourceRefused("source_unavailable") from None
    return path


def _env(scratch: Path) -> dict:
    """A git environment with no user config and no prompt. Nothing is inherited."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(scratch / "home"),
        "TMPDIR": str(scratch / "tmp"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_COUNT": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "LC_ALL": "C",
        "LANG": "C",
    }


class _CapPassed(Exception):
    """A stream of the child passed its cap. Nothing more of it was read."""


def _run(args: list[str], scratch: Path, *, cwd: Path | None = None, limit: int | None = None) -> bytes:
    """Start one git child, read it through the capped reader, end its group on every way out.

    ``limit`` caps stdout (the listing cap when None); stderr has its own cap.
    """
    figures = _figures()
    if limit is None:
        limit = figures.max_listing_bytes
    try:
        proc = subprocess.Popen(
            args, cwd=str(cwd or scratch / "repo"), env=_env(scratch), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    except OSError:
        raise SourceRefused("source_unavailable") from None
    in_flight = None
    try:
        deadline = time.monotonic() + figures.child_deadline_s
        try:
            out = _read_capped(proc, limit, figures.max_stderr_bytes, deadline, figures.read_chunk_bytes)
            _wait_exit_unreaped(proc, deadline, figures.reap_poll_s)
        except (_CapPassed, subprocess.TimeoutExpired, OSError):
            raise SourceRefused("source_unavailable") from None
    except BaseException as exc:
        in_flight = exc
        raise
    finally:
        if not _end_group(proc, figures.reap_wait_s, figures.reap_poll_s):
            figures.unended = scratch
            # An interrupt, an exit and a MemoryError go on as themselves; the scratch is still kept.
            if in_flight is None or (isinstance(in_flight, Exception) and not isinstance(in_flight, MemoryError)):
                raise _unended(proc.pid, scratch) from in_flight
    if proc.returncode != 0:
        raise SourceRefused("source_unavailable")
    return out


def _read_chunk(fd: int, size: int) -> bytes:
    return os.read(fd, size)


def _read_capped(proc: subprocess.Popen, limit: int, stderr_cap: int, deadline: float, chunk: int) -> bytes:
    """Read stdout and stderr until both shut. Stop at the first byte past a cap, or at the deadline.

    No stream is read past its cap by more than one byte. Stderr is counted and not kept.
    """
    out_fd = proc.stdout.fileno()
    caps = {out_fd: limit, proc.stderr.fileno(): stderr_cap}
    counted = dict.fromkeys(caps, 0)
    out = io.BytesIO()
    with selectors.DefaultSelector() as chooser:
        for fd in caps:
            chooser.register(fd, selectors.EVENT_READ)
        while chooser.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(proc.args, left)
            for key, _events in chooser.select(left):
                fd = key.fd
                data = _read_chunk(fd, min(chunk, caps[fd] - counted[fd] + 1))
                if not data:
                    chooser.unregister(fd)
                    continue
                counted[fd] += len(data)
                if counted[fd] > caps[fd]:
                    raise _CapPassed()
                if fd == out_fd:
                    out.write(data)
    return out.getvalue()


def _wait_exit_unreaped(proc: subprocess.Popen, deadline: float, poll: float) -> None:
    """Wait until the child exits, by the deadline, and leave it unreaped.

    An unreaped child keeps its process id, so the group kill after it cannot
    reach a process that later took the same id.
    """
    opener = getattr(os, "pidfd_open", None)
    if opener is not None:
        try:
            fd = opener(proc.pid)
        except OSError:
            fd = None
        if fd is not None:
            try:
                ready, _write, _error = select.select([fd], [], [], max(0.0, deadline - time.monotonic()))
            finally:
                os.close(fd)
            if not ready:
                raise subprocess.TimeoutExpired(proc.args, 0)
            return
    while True:
        try:
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return
        except ChildProcessError:
            return
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(proc.args, 0)
        time.sleep(min(poll, left))


def _end_group(proc: subprocess.Popen, reap_wait_s: float, poll: float) -> bool:
    """Kill the child's session, reap the child, and prove no member is left. True when proven.

    An interrupt that comes meanwhile waits until the end is proven or the wait is over.
    """
    mask = getattr(signal, "pthread_sigmask", None)
    blocked = mask(signal.SIG_BLOCK, {signal.SIGINT}) if mask is not None else None
    try:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass  # A group that is gone is not an error; the proof below decides.
        end = time.monotonic() + reap_wait_s
        try:
            proc.wait(timeout=reap_wait_s)
        except (subprocess.TimeoutExpired, OSError):
            pass
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
        while not _group_gone(proc.pid):
            left = end - time.monotonic()
            if left <= 0:
                return False
            time.sleep(min(poll, left))
        return True
    finally:
        if blocked is not None:
            mask(signal.SIG_SETMASK, blocked)


def _group_gone(pgid: int) -> bool:
    """True when no process, a zombie included, is left in the group ``pgid``."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def _unended(pgid: int, scratch: Path) -> SourceRefused:
    return SourceRefused("source_process_unended", (
        f"a git process this install started may still be running, in process group {pgid}; "
        f"its folder {scratch} was kept and not removed. End that process group, then remove the folder."),
        kept=scratch)


def _git(scratch: Path, *args: str, limit: int | None = None) -> bytes:
    hooks = str(scratch / "hooks")
    return _run([
        _GIT, "-c", "maintenance.auto=false", "-c", f"core.hooksPath={hooks}",
        "-c", "core.fsmonitor=", "-c", "core.sshCommand=", "-c", "core.autocrlf=false",
        *args,
    ], scratch, limit=limit)


def _fetch(scratch: Path, bare: Path, commit: str, path: str, expected: str, install_scripts: tuple) -> bytes:
    hooks = str(scratch / "hooks")
    _git(scratch, "init", "--quiet", "--template", str(scratch / "template"), "-b", "scratch")
    bare_text = _git(scratch, "--git-dir", str(bare), "rev-parse", "--is-bare-repository")
    if bare_text != b"true\n":
        raise SourceRefused("source_not_local")
    # git runs --upload-pack through a shell. Every part is quoted, so a hooks
    # path that contains a semicolon, a space, a quote or a dollar sign stays data.
    upload = " ".join(shlex.quote(part) for part in (
        _GIT, "-c", f"core.hooksPath={hooks}", "-c", "core.fsmonitor=",
        "-c", "core.sshCommand=", "upload-pack"))
    _git(scratch, "fetch", "--upload-pack", upload, "--no-tags", "--no-recurse-submodules", "--", str(bare), commit)
    fetched = _git(scratch, "rev-parse", "--verify", "FETCH_HEAD")
    if fetched != (commit + "\n").encode("ascii"):
        raise SourceRefused("source_commit_mismatch")
    _git(scratch, "update-ref", "refs/pin/plugin", "FETCH_HEAD")
    _git(scratch, "symbolic-ref", "HEAD", "refs/pin/plugin")
    head = _git(scratch, "rev-parse", "--verify", "HEAD")
    if head != (commit + "\n").encode("ascii"):
        raise SourceRefused("source_commit_mismatch")
    kind = _git(scratch, "cat-file", "-t", "HEAD")
    if kind != b"commit\n":
        raise SourceRefused("source_commit_mismatch")
    listing = _git(scratch, "ls-tree", "-r", "-z", "HEAD")
    records = _records(listing)
    _refuse_scripts(records, install_scripts)
    _refuse_symlinks(scratch, records)
    found = records.get(path)
    if found is None:
        raise SourceRefused("source_unavailable")
    mode, _sha = found
    if mode == "120000" or _symlink_record_escapes(path, mode, scratch):
        raise SourceRefused("source_symlink_escapes")
    if mode not in ("100644", "100755"):
        raise SourceRefused("source_not_regular")
    size_text = _git(scratch, "cat-file", "-s", f"HEAD:{path}")
    try:
        size = int(size_text.strip())
    except ValueError:
        raise SourceRefused("source_unavailable") from None
    max_blob = _figures().max_blob_bytes
    if size > max_blob or size < 0:
        raise SourceRefused("source_unavailable")
    blob = _git(scratch, "cat-file", "blob", f"HEAD:{path}", limit=max_blob + 1)
    if len(blob) != size or hashlib.sha256(blob).hexdigest() != expected:
        raise SourceRefused("source_digest_mismatch")
    return blob


def _records(listing: bytes) -> dict:
    found = {}
    for record in listing.split(b"\0"):
        if not record:
            continue
        try:
            text = record.decode("utf-8")
            mode, rest = text.split(" ", 1)
            _kind, rest = rest.split(" ", 1)
            _sha, name = rest.split("\t", 1)
        except (UnicodeDecodeError, ValueError):
            raise SourceRefused("source_unavailable") from None
        if name in found:
            raise SourceRefused("source_unavailable")
        found[name] = (mode, _sha)
    return found


def _refuse_scripts(records: dict, install_scripts: tuple) -> None:
    named = {posixpath.normpath(script) for script in install_scripts if type(script) is str}
    for name in records:
        base = posixpath.basename(name)
        if base in _INSTALL_SCRIPT_NAMES or name in named or posixpath.normpath(name) in named:
            raise SourceRefused("source_install_script")


def _refuse_symlinks(scratch: Path, records: dict) -> None:
    for name, (mode, _sha) in records.items():
        if mode != "120000":
            continue
        if _symlink_record_escapes(name, mode, scratch):
            raise SourceRefused("source_symlink_escapes")


def _symlink_record_escapes(name: str, mode: str, scratch: Path) -> bool:
    if mode != "120000":
        return False
    target = _git(scratch, "cat-file", "blob", f"HEAD:{name}", limit=_MAX_SYMLINK_TARGET)
    if b"\x00" in target or target.startswith(b"/") or target.startswith(b"\\"):
        return True
    try:
        text = target.decode("utf-8")
    except UnicodeDecodeError:
        return True
    if text.startswith("/") or text.startswith("\\"):
        return True
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(name), text))
    return joined == ".." or joined.startswith("../") or joined.startswith("/")


def _remove_tree(path: Path) -> None:
    """Remove a scratch tree. A symlink is unlinked and not followed."""
    if not os.path.lexists(path):
        return
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        os.unlink(path)
        return
    for name in os.listdir(path):
        _remove_tree(path / name)
    os.rmdir(path)
