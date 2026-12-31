"""Each attempt's own scratch runtime: a new TMPDIR and a new XDG_RUNTIME_DIR, removed afterwards.

Defaults (EVAL brief, item 3): XDG_RUNTIME_DIR under /dev/shm/csl-lanes-eval/<attempt> (tmpfs, as the
real runtime folder is) and TMPDIR under /var/tmp/csl-lanes-eval/<attempt> (outside every home: the
subscription-route guard refuses a route home inside the operator's home). The bases may be moved
for tests; they may never be inside the operator's home (TMPDIR) or be the real runtime folder.
The runner creates both folders, so it removes both; it removes nothing else.
DBUS_SESSION_BUS_ADDRESS is never passed on, so nothing an attempt starts reaches the user manager.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from eval.gitutil import _is_link_or_reparse as is_link

DEFAULT_TMP_BASE = Path("/var/tmp/csl-lanes-eval")
DEFAULT_XDG_BASE = Path("/dev/shm/csl-lanes-eval")
ATTEMPT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")


class ScratchError(RuntimeError):
    pass


@dataclass
class Scratch:
    attempt_id: str
    tmpdir: Path
    xdg_runtime_dir: Path
    removed: bool | None = None

    @property
    def home(self) -> Path:
        return self.tmpdir / "home"


def _real_runtime_dir() -> Path:
    return Path(f"/run/user/{os.getuid()}")


def check_bases(tmp_base: Path, xdg_base: Path) -> None:
    tmp_base, xdg_base = Path(tmp_base), Path(xdg_base)
    if not tmp_base.is_absolute() or not xdg_base.is_absolute():
        raise ScratchError("scratch bases must be absolute paths")
    home = Path(os.path.expanduser("~")).resolve()
    tmp_resolved = tmp_base.resolve()
    if tmp_resolved == home or home in tmp_resolved.parents:
        raise ScratchError(f"TMPDIR base {tmp_base} is inside the home folder {home}")
    runtime = _real_runtime_dir()
    xdg_resolved = xdg_base.resolve()
    if xdg_resolved == runtime or runtime in xdg_resolved.parents:
        raise ScratchError(f"XDG_RUNTIME_DIR base {xdg_base} is the real runtime folder {runtime}")
    if tmp_resolved == xdg_resolved:
        raise ScratchError(f"both scratch bases are {tmp_base}: an attempt's two folders would be one")
    for base in (tmp_base, xdg_base):
        # The base, or the nearest part of it that exists, must be a folder: a file there (or a dangling
        # link) is the caller's mistake, refused here, not once per attempt.
        here = base
        while not os.path.lexists(here) and here != here.parent:
            here = here.parent
        if not here.is_dir():
            raise ScratchError(f"scratch base {base}: {here} is not a folder")


def _make_base(base: Path) -> None:
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = base.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise ScratchError(f"{base} is not a folder this user owns")


def unlock(folder) -> None:
    """Give the owner back every right on a real folder. Nothing else is changed: chmod follows a link, and
    a file may be a hard link, so either could change the mode of a file outside the tree."""
    info = os.lstat(folder)
    if stat.S_ISDIR(info.st_mode) and not is_link(info) and info.st_mode & stat.S_IRWXU != stat.S_IRWXU:
        os.chmod(folder, stat.S_IRWXU)


def remove(path: Path) -> None:
    """Remove what stands at ``path``: a tree whatever modes the engine left on its folders, a file, or a
    link (never what it leads to)."""
    def onexc(function, target, exc):
        # Every folder of the tree is unlocked before this runs. What can still refuse is the folder above
        # the path itself or, on Windows, a read-only file; a hard-linked one is shared, so it is left.
        if function not in (os.unlink, os.rmdir) or not isinstance(exc, PermissionError):
            raise exc
        unlock(os.path.dirname(target))
        info = os.lstat(target)
        if os.name == "nt" and stat.S_ISREG(info.st_mode) and not is_link(info) and info.st_nlink == 1:
            os.chmod(target, stat.S_IWRITE)
        function(target)

    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return
    if stat.S_ISDIR(info.st_mode) and not is_link(info):
        with suppress(OSError):  # what cannot be unlocked is reported by the removal
            unlock(path)
        for folder, names, _ in os.walk(path):  # top down: a folder is unlocked before it is listed
            for name in names:
                with suppress(OSError):
                    unlock(os.path.join(folder, name))
        shutil.rmtree(path, onexc=onexc)
        return
    try:
        os.unlink(path)
    except PermissionError as exc:
        onexc(os.unlink, os.fspath(path), exc)


def _rmtree(path: Path) -> None:
    """One of an attempt's own two folders, when the attempt ends."""
    remove(path)


@contextmanager
def attempt(attempt_id: str, tmp_base: Path = DEFAULT_TMP_BASE, xdg_base: Path = DEFAULT_XDG_BASE):
    """Create both folders (never reusing one), yield them, remove both whatever happens."""
    if not ATTEMPT_ID.fullmatch(attempt_id):
        raise ScratchError(f"bad attempt id {attempt_id!r}")
    tmp_base, xdg_base = Path(tmp_base), Path(xdg_base)
    check_bases(tmp_base, xdg_base)
    _make_base(tmp_base)
    _make_base(xdg_base)
    tmpdir = tmp_base / attempt_id
    xdg = xdg_base / attempt_id
    scratch = Scratch(attempt_id, tmpdir, xdg)
    try:
        with ExitStack() as cleanup:
            for folder in (tmpdir, xdg):
                try:
                    folder.mkdir(mode=0o700)
                except FileExistsError:
                    raise ScratchError(f"{folder} already exists: an attempt folder is never reused") from None
                cleanup.callback(_rmtree, folder)
            scratch.home.mkdir(mode=0o700)
            yield scratch
    finally:
        scratch.removed = not os.path.lexists(tmpdir) and not os.path.lexists(xdg)


def environment(scratch: Scratch, *, home: Path | None = None, extra: dict | None = None) -> dict:
    """A clean environment for a process an attempt starts. Nothing is inherited but PATH.

    ``extra`` is applied FIRST and the attempt's own values after it, so nothing passed in can move
    TMPDIR, XDG_RUNTIME_DIR, HOME or PATH, or bring in DBUS_SESSION_BUS_ADDRESS."""
    env = dict(extra or {})
    env.update({
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "HOME": str(home if home is not None else scratch.home),
        "TMPDIR": str(scratch.tmpdir),
        "XDG_RUNTIME_DIR": str(scratch.xdg_runtime_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    return env
