"""git, run apart from the operator's own configuration, with fixed identities and dates.

Every repository this package makes (a task's fresh copy, a harvest check) is made with no global or
system configuration, no template (so no hooks), a fixed author, committer and date. The same files
then always give the same commit, and a task's start tree can be checked against its pinned tree id.
"""
from __future__ import annotations

import os
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path

FIXED_DATE = "2026-01-01T00:00:00+0000"
IDENTITY = ("recursion-eval", "eval@invalid")
GIT_TIMEOUT_S = 300
OBJECT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_WIN_REPARSE_POINT = 0x400


class GitError(RuntimeError):
    pass


def _hardened_config_args() -> tuple[str, ...]:
    return (
        "-c", "core.autocrlf=false",
        "-c", "core.safecrlf=false",
        "-c", "core.quotePath=false",
        "-c", "core.longpaths=true",
        "-c", "core.fsmonitor=false",
        "-c", "core.commitGraph=false",
        "-c", f"core.hooksPath={os.devnull}",
        "-c", "core.sshCommand=false",
        "-c", "core.pager=cat",
        "-c", "core.askPass=",
        "-c", "core.attributesFile=",
        "-c", "core.editor=false",
        "-c", "credential.helper=",
        "-c", "gc.auto=0",
        "-c", "log.showSignature=false",
        "-c", "gpg.program=false",
        "-c", "gpg.openpgp.program=false",
        "-c", "gpg.ssh.program=false",
        "-c", "gpg.x509.program=false",
        "-c", "protocol.allow=never",
    )


def git_env(extra: dict | None = None) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "XDG_CONFIG_HOME": os.devnull,
        "GIT_TEMPLATE_DIR": "",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "GIT_ASKPASS": "",
        "GIT_SSH_COMMAND": "false",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_AUTHOR_NAME": IDENTITY[0],
        "GIT_AUTHOR_EMAIL": IDENTITY[1],
        "GIT_COMMITTER_NAME": IDENTITY[0],
        "GIT_COMMITTER_EMAIL": IDENTITY[1],
        "GIT_AUTHOR_DATE": FIXED_DATE,
        "GIT_COMMITTER_DATE": FIXED_DATE,
        "LC_ALL": "C",
        "HOME": os.devnull,
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "COMSPEC", "TEMP", "TMP"):
            if key in os.environ:
                env[key] = os.environ[key]
    if extra:
        env.update(extra)
    return env


def git(args: list, cwd: Path, *, input: bytes | None = None, check: bool = True) -> bytes:
    if any(not isinstance(arg, str) or "\0" in arg for arg in args):
        raise GitError("a git argument must be text without a NUL")
    command = ["git", *_hardened_config_args(), *args]
    # Where cwd holds no repository git can read (an engine can break its .git), git would go on to the
    # folders above it and work on whatever repository it finds there.
    env = git_env({"GIT_CEILING_DIRECTORIES": os.path.dirname(os.path.realpath(cwd))})
    try:
        result = subprocess.run(command, cwd=str(cwd), input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, check=False, timeout=GIT_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {exc.timeout:g} s") from exc
    except OSError as exc:
        raise GitError(f"git {args[0]} could not be started in {cwd}: {exc}") from exc
    if check and result.returncode != 0:
        raise GitError(f"git {' '.join(args[:3])} failed ({result.returncode}): "
                       f"{result.stderr.decode('utf-8', 'replace').strip()[:500]}")
    return result.stdout


def _lstat_or_none(path: Path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise GitError(f"cannot inspect {path.name}: {exc}") from exc


def _is_link_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_POINT)


def _require_real_dir(path: Path, label: str) -> None:
    st = _lstat_or_none(path)
    if st is None or _is_link_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
        raise GitError(f"untrusted or missing {label} directory in worktree")


def _require_safe_regular(path: Path, label: str, *, required: bool = False):
    st = _lstat_or_none(path)
    if st is None:
        if required:
            raise GitError(f"missing {label} in worktree")
        return None
    if _is_link_or_reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
        raise GitError(f"untrusted {label} in worktree")
    return st


def _unlink_safe_regular(path: Path, label: str) -> None:
    st = _require_safe_regular(path, label)
    if st is None:
        return
    try:
        os.unlink(path)
    except PermissionError:
        try:
            os.chmod(path, 0o600)
            os.unlink(path)
        except OSError as exc:
            raise GitError(f"cannot remove {label} in worktree: {exc}") from exc
    except OSError as exc:
        raise GitError(f"cannot remove {label} in worktree: {exc}") from exc


def _probe_case_insensitive(dotgit: Path) -> bool:
    try:
        return os.path.samefile(dotgit / "HEAD", dotgit / "head")
    except OSError:
        return False


def _probe_filemode(fd: int) -> bool:
    if os.name == "nt" or not hasattr(os, "fchmod"):
        return False
    try:
        os.fchmod(fd, 0o700)
        can_set = bool(os.fstat(fd).st_mode & 0o100)
        os.fchmod(fd, 0o600)
        can_clear = not bool(os.fstat(fd).st_mode & 0o100)
        return can_set and can_clear
    except OSError:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        return False


def _probe_symlinks(dotgit: Path) -> bool:
    if os.name == "nt":
        return False
    probe = dotgit / f".symlink-probe-{secrets.token_hex(8)}"
    try:
        os.symlink("probe", probe)
    except OSError:
        return False
    try:
        os.unlink(probe)
    except OSError:
        pass
    return True


def _clean_worktree_config(dotgit: Path, *, filemode: bool | None = None, ignorecase: bool | None = None,
                           symlinks: bool | None = None) -> bytes:
    if filemode is None:
        filemode = os.name != "nt"
    if ignorecase is None:
        ignorecase = _probe_case_insensitive(dotgit)
    if symlinks is None:
        symlinks = _probe_symlinks(dotgit)
    lines = [
        "[core]",
        "\trepositoryformatversion = 0",
        f"\tfilemode = {'true' if filemode else 'false'}",
        "\tbare = false",
        "\tlogallrefupdates = true",
        "\tfsmonitor = false",
    ]
    if not symlinks:
        lines.append("\tsymlinks = false")
    if ignorecase:
        lines.append("\tignorecase = true")
    if sys.platform == "darwin":
        lines.append("\tprecomposeunicode = true")
    return ("\n".join(lines) + "\n").encode("ascii")


def _write_clean_config(dotgit: Path) -> None:
    cfg = dotgit / "config"
    cfg_st = _require_safe_regular(cfg, ".git/config")
    tmp = dotgit / f".config-clean-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        fd = os.open(tmp, flags, 0o600)
        created = True
        try:
            data = _clean_worktree_config(
                dotgit,
                filemode=_probe_filemode(fd),
                ignorecase=_probe_case_insensitive(dotgit),
                symlinks=_probe_symlinks(dotgit),
            )
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while writing .git/config")
                written += n
        finally:
            os.close(fd)
        try:
            os.replace(tmp, cfg)
        except PermissionError:
            if cfg_st is None:
                raise
            os.chmod(cfg, 0o600)
            os.replace(tmp, cfg)
        created = False
    except OSError as exc:
        raise GitError(f"cannot sanitize .git/config in worktree: {exc}") from exc
    finally:
        if created:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _refuse_links_in_dir(root: Path, label: str, *, recursive: bool = False) -> None:
    stack = [(root, label)]
    while stack:
        current, cur_label = stack.pop()
        try:
            with os.scandir(current) as entries:
                items = list(entries)
        except OSError as exc:
            raise GitError(f"cannot inspect {cur_label} in worktree: {exc}") from exc
        for entry in items:
            child = Path(entry.path)
            st = _lstat_or_none(child)
            if st is None:
                continue
            if _is_link_or_reparse(st):
                raise GitError(f"untrusted link in {cur_label}/{entry.name} in worktree")
            if not stat.S_ISREG(st.st_mode) and not stat.S_ISDIR(st.st_mode):
                # git opens what it finds here, and opening a FIFO waits for a writer.
                raise GitError(f"untrusted special file {cur_label}/{entry.name} in worktree")
            if recursive and stat.S_ISDIR(st.st_mode):
                stack.append((child, f"{cur_label}/{entry.name}"))


def _sanitize_worktree_git(work: Path) -> None:
    """Reset worktree-local git metadata before running parent-harness git commands."""
    _require_real_dir(work, "work")   # through a link, this would reset some other repository
    dotgit = work / ".git"
    _require_real_dir(dotgit, ".git")
    for forbidden in ("commondir", "gitdir"):
        if _lstat_or_none(dotgit / forbidden) is not None:
            raise GitError(f"untrusted .git/{forbidden} in worktree")
    _require_safe_regular(dotgit / "HEAD", ".git/HEAD", required=True)
    objects_dir = dotgit / "objects"
    _require_real_dir(objects_dir, ".git/objects")
    _refuse_links_in_dir(objects_dir, ".git/objects")
    pack_dir = objects_dir / "pack"
    pack_st = _lstat_or_none(pack_dir)
    if pack_st is not None:
        if not stat.S_ISDIR(pack_st.st_mode):
            raise GitError("untrusted .git/objects/pack in worktree")
        _refuse_links_in_dir(pack_dir, ".git/objects/pack")
    obj_info = objects_dir / "info"
    obj_info_st = _lstat_or_none(obj_info)
    if obj_info_st is not None:
        if not stat.S_ISDIR(obj_info_st.st_mode):
            raise GitError("untrusted .git/objects/info in worktree")
        _refuse_links_in_dir(obj_info, ".git/objects/info")
        for alt in ("alternates", "http-alternates"):
            if _lstat_or_none(obj_info / alt) is not None:
                raise GitError(f"untrusted .git/objects/info/{alt} in worktree")
    refs_dir = dotgit / "refs"
    _require_real_dir(refs_dir, ".git/refs")
    _refuse_links_in_dir(refs_dir, ".git/refs", recursive=True)
    _require_safe_regular(dotgit / "packed-refs", ".git/packed-refs")
    for subdir in ("logs", "modules", "worktrees"):
        sub = dotgit / subdir
        sub_st = _lstat_or_none(sub)
        if sub_st is not None:
            if _is_link_or_reparse(sub_st) or not stat.S_ISDIR(sub_st.st_mode):
                raise GitError(f"untrusted .git/{subdir} in worktree")
            _refuse_links_in_dir(sub, f".git/{subdir}", recursive=(subdir == "logs"))
    hooks_st = _lstat_or_none(dotgit / "hooks")
    if hooks_st is not None and _is_link_or_reparse(hooks_st):
        raise GitError("untrusted .git/hooks link in worktree")
    _require_safe_regular(dotgit / "index", ".git/index")
    # A git killed with its engine leaves its lock behind, and every later index write would refuse.
    _unlink_safe_regular(dotgit / "index.lock", ".git/index.lock")
    info_dir = dotgit / "info"
    info_st = _lstat_or_none(info_dir)
    if info_st is not None:
        if _is_link_or_reparse(info_st) or not stat.S_ISDIR(info_st.st_mode):
            raise GitError("untrusted .git/info in worktree")
        _unlink_safe_regular(info_dir / "exclude", ".git/info/exclude")
        _unlink_safe_regular(info_dir / "attributes", ".git/info/attributes")
    _unlink_safe_regular(dotgit / "config.worktree", ".git/config.worktree")
    _write_clean_config(dotgit)


def stage_task_files(work: Path) -> None:
    """Put every file under ``work`` into its index, those its own .gitignore matches included.

    Called only where ``work`` holds exactly a task's stored files: a fresh copy of a start tree, with or
    without the reference solution and the hidden tests laid over it, before anything has run in it. Every
    such file is a path the source commit tracks, and a source repository may track a file its .gitignore
    matches (added with ``git add --force``, or tracked before the rule was written); a plain ``git add -A``
    would leave it out and give another tree than the source commit's. ``--force`` adds nothing more here,
    because nothing else is in the folder. After an engine has run, use :func:`diff_from`, which does not
    force: the files a run leaves that the task never tracked and its .gitignore matches stay out.
    """
    git(["add", "--all", "--force"], work)


def snapshot(work: Path, message: str = "task start") -> tuple:
    """Make ``work`` a new repository holding its files as one commit. Returns (commit, tree)."""
    if _lstat_or_none(work / ".git") is not None:
        raise GitError("snapshot requires a fresh worktree without an existing .git entry")
    git(["init", "-q", "--template=", "-b", "main"], work)
    stage_task_files(work)
    git(["commit", "-q", "--allow-empty", "-m", message], work)
    commit = git(["rev-parse", "HEAD"], work).decode().strip()
    tree = git(["rev-parse", "HEAD^{tree}"], work).decode().strip()
    return commit, tree


def tree_of_files(work: Path) -> str:
    """The tree id the files under ``work`` would have, from a throwaway repository."""
    dotgit = work / ".git"
    if _lstat_or_none(dotgit) is not None:
        _sanitize_worktree_git(work)
        _unlink_safe_regular(dotgit / "index", ".git/index")
    else:
        git(["init", "-q", "--template=", "-b", "main"], work)
    stage_task_files(work)
    return git(["write-tree"], work).decode().strip()


def diff_from(work: Path, base_commit: str) -> tuple:
    """Everything that changed under ``work`` since ``base_commit``, new files included.

    Returns (binary diff bytes, sorted changed paths). Works when the engine made commits of its own.
    Not forced: a path the task tracks is in the index since :func:`snapshot`, so its changes and deletion
    are staged even when .gitignore matches it, and a new file that .gitignore matches stays out.
    """
    if type(base_commit) is not str or not OBJECT_ID.fullmatch(base_commit):
        # A name (HEAD, a branch) is refused too: the engine can move it to hide what it changed.
        raise GitError(f"invalid base revision {base_commit!r}")
    _sanitize_worktree_git(work)
    git(["rev-parse", "--verify", "--quiet", f"{base_commit}^{{tree}}"], work)
    _unlink_safe_regular(work / ".git" / "index", ".git/index")
    git(["read-tree", base_commit], work)
    git(["add", "-A"], work)
    diff = git(["diff", "--cached", "--binary", "--no-color", "--no-ext-diff", "--no-textconv", base_commit, "--"],
               work)
    # Count every changed path, including the old path of a renamed file.
    names = git(["diff", "--cached", "--no-renames", "--name-only", "-z", "--no-ext-diff", "--no-textconv",
                 base_commit, "--"], work)
    paths = sorted(p for p in names.decode("utf-8", "surrogateescape").split("\0") if p)
    return diff, paths
