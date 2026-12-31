"""Fetch one plugin file, or a registry's tree, from a git repository.

This is the code in recursion that fetches. It uses the git program already
on the machine and no other package. A plugin source is a local bare
repository: an address with a scheme, or a ``git@`` path, is refused before
git is started. A registry (``registry_checkout``) is a local bare repository
or a ``file://`` address of one; an ``https://`` address is recognised and
refused (below), and every other scheme is refused before git is started.

What this refuses, before any byte is returned for the profile:

- a branch name, a tag name, or any commit that is not 40 lowercase hex
- a path that is absolute or contains ``..``
- a symbolic link whose target leaves the tree, also by way of the tree's other links, and a symbolic
  link at the file
- an install script in the tree, or a manifest that names one
- for a registry: a symbolic link or a submodule anywhere in the tree, and a name that another system
  reads as another file (``_require_portable``)

The scratch directory is mode 0700 and is removed on success and on failure.
Every git step is read as it runs, to at most its figure: a step whose output
passes its figure, or whose error text passes ``_MAX_STDERR``, is ended there
(its process group is killed) and refused, so no output is held past a figure.
Before each fetch the objects it would bring are measured in the source with
``git rev-list --disk-usage``, and a fetch over ``_MAX_FETCH_BYTES`` is refused
before any object is copied. The source is not trusted to agree with itself: its
``refs/replace`` are not read, its pack bitmaps do not choose what is sent, a
repository nested in it is not read in its place, and no transport its own
configuration names can start (``_env``, ``_upload``).
Nothing in the fetched tree is executed. The file bytes are the git object,
read with ``git cat-file``. The work tree is not checked out, so a filter or
a hook in the tree has nothing to run. The scratch repository's HEAD is the
named commit, and a mismatch is refused. A plugin fetch and a registry fetch
pin the commit by the same steps (``_pin``).

A registry's commit must be one the registry publishes: after the pin, the refs
``_PUBLISHED_REFS`` names are fetched from the registry by name into the scratch
repository, and a commit that none of them holds (one served by its id alone)
refuses ``registry_commit_not_published``. An ``https://`` registry is refused
``registry_transport_unproven`` until that proof is built and tested for a
remote transport; a local clone of it is read instead.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
import posixpath
import re
import secrets
import selectors
import shlex
import signal
import stat
import subprocess
import time
import urllib.parse

__all__ = ["SourceRefused", "fetch_plugin_source", "registry_address", "registry_checkout"]

_GIT = "/usr/bin/git"
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
# A file name in a registry's tree: a release folder may hold "+" (registry.py _VERSION_DIR allows it).
_REGISTRY_SEGMENT = re.compile(r"[A-Za-z0-9._+-]+")
_ABS = re.compile(r"/[A-Za-z0-9._/-]+")
# A registry's local path may also hold a space (a mirror under "Plugin Registries").
_REGISTRY_ABS = re.compile(r"/[A-Za-z0-9._/ -]+")
_HTTPS = re.compile(r"https://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(/[A-Za-z0-9._-]+)+")
# A link target that a Windows reader takes as a path of its own: a backslash anywhere, or a drive.
_WINDOWS_TARGET = re.compile(r"[A-Za-z]:|[^\\]*\\")
# The names Windows gives to devices, whatever extension follows.
_DEVICE_NAMES = frozenset({"con", "prn", "aux", "nul", *(f"{port}{n}" for port in ("com", "lpt") for n in range(1, 10))})
_INSTALL_SCRIPT_NAMES = frozenset({
    "install", "install.sh", "install.py", "install.bash", "install.cmd",
    "setup.sh", "setup.py", "setup.bash",
})
# Each figure below becomes a row of the person's settings file once that file is on this base; until
# then it stands here, in one place, with its present value as the shipped first value.
_MAX_BLOB = 8 * 1024 * 1024
_MAX_LISTING = 2 * 1024 * 1024
_MAX_STDERR = 64 * 1024
# The most bytes, as the source stores them, one fetch may bring into the scratch repository (the commit and
# its history, or a published ref beyond it). Measured in the source before the fetch starts.
_MAX_FETCH_BYTES = 1024 * 1024 * 1024
# The most symbolic links a plugin's tree may hold: each one is read by a git step of its own.
_MAX_LINKS = 1024
# The most path parts one link may be followed through. A chain past it (a loop never ends) is refused.
_MAX_LINK_STEPS = 10000
# Bytes taken from a git step's pipe at one read.
_READ_CHUNK = 64 * 1024
# Seconds one git step may take before it is ended and the fetch is refused.
_STEP_SECONDS = 30
# Seconds to wait for an ended git step to go.
_END_WAIT_SECONDS = 5
# A registry tree: the most files, and the most bytes in all, its registry/ and examples/ areas may hold.
_MAX_REGISTRY_FILES = 10000
_MAX_REGISTRY_BYTES = 256 * 1024 * 1024
# The folders of a registry's tree that the registry check reads. Nothing else of the tree is written.
_REGISTRY_AREAS = ("registry", "examples")
# The refs of a registry whose history counts as published: the default branch only, the narrowest,
# which is what a registry's own publishing moves. More (every branch, tags) is a choice to settle; this
# becomes a row of the person's settings file once that file is on this base.
_PUBLISHED_REFS = ("HEAD",)


class SourceRefused(Exception):
    """The fetch did not return bytes. ``code`` is stable."""

    def __init__(self, code: str, path: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        # For a registry: the file in the fetched tree the refusal is about, when there is one.
        self.path = path


def fetch_plugin_source(repository: str, commit: str, path: str, *, expected_sha256: str,
                        install_scripts: tuple = ()) -> bytes:
    """Return the file at ``commit``:``path`` after every check, or refuse.

    ``expected_sha256`` is the digest the profile would store. A different
    byte, including a one-byte change, refuses and returns nothing.
    """
    if install_scripts:
        raise SourceRefused("source_install_script")
    _require_commit(commit)
    _require_path(path)
    bare = _require_local(repository)
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise SourceRefused("source_digest_mismatch")
    scratch = _make_scratch()
    fetched = False
    try:
        blob = _fetch(scratch, bare, commit, path, expected_sha256, install_scripts)
        fetched = True
    finally:
        # A removal that fails while a refusal is being raised never replaces it.
        try:
            _remove_tree(scratch)
        except OSError:
            if fetched:
                raise SourceRefused("source_unavailable") from None
    return blob


def registry_address(address: object) -> tuple[str, str]:
    """``(kind, value)`` for a registry address: ``local`` with a folder path, or ``https`` with the URL.

    A ``file://`` address is its folder path, percent-decoded. Every other scheme, a ``git@`` path, a URL with a user,
    a query or a fragment, a ``file://`` address that names a host, an ``https://`` one with a ``.`` or ``..`` part, a
    port outside 1 to 65535 or a host label that is empty or starts or ends with a dash, a relative path, a character
    that cannot be printed and percent-encoded bytes that are no text refuse ``registry_address_refused``. The folder
    path is not checked here: ``_require_local`` does that, a decoded NUL or line end among what it refuses.
    """
    if type(address) is not str or not address or not address.isprintable():
        raise SourceRefused("registry_address_refused")
    lowered = address.lower()
    if lowered.startswith("file://"):
        rest = address[len("file://"):]
        if not rest.startswith("/") or "?" in rest or "#" in rest:  # a host, a user, a query or a fragment
            raise SourceRefused("registry_address_refused")
        # A file:// address is percent-encoded ("%20" is a space); the decoded path is checked as any other.
        try:
            return "local", urllib.parse.unquote(rest, errors="strict")
        except UnicodeDecodeError:  # never read as another path, with a mark in place of each byte
            raise SourceRefused("registry_address_refused") from None
    if lowered.startswith("https://"):
        form = _HTTPS.fullmatch(address)
        if (form is not None and 1 <= int(form[2] or 443) <= 65535
                and not any(not label or label[0] == "-" or label[-1] == "-" for label in form[1].split("."))
                and not {".", ".."}.intersection(address.split("/"))):
            return "https", address
        raise SourceRefused("registry_address_refused")
    # Every other scheme, a git@ form and a relative path: none starts with a slash.
    if not address.startswith("/"):
        raise SourceRefused("registry_address_refused")
    return "local", address


@contextlib.contextmanager
def registry_checkout(address: str, commit: str):
    """Yield a folder holding the registry's ``registry/`` and ``examples/`` at ``commit``, then remove it.

    The folder is written from the git objects of that one commit: no history, no ref and no file outside
    those two areas is written. A symbolic link or a submodule anywhere in the commit's tree refuses
    ``registry_link_refused`` before any file is written; an install script by name in those areas refuses
    ``source_install_script``; a tree over the file or byte figures refuses ``registry_too_large``.
    """
    _require_commit(commit)
    kind, value = registry_address(address)
    if kind != "local":
        raise SourceRefused("registry_transport_unproven")
    source = str(_require_local(value, _REGISTRY_ABS))
    scratch = _make_scratch()
    try:
        records = _pin(scratch, source, commit, over="registry_too_large", bad_name="source_path_escapes")
        _require_published(scratch, source, commit)
        tree = scratch / "tree"
        _write_registry_tree(scratch, tree, records)
        yield tree
    finally:
        try:
            _remove_tree(scratch)
        except OSError:
            # A removal that fails never replaces the refusal being raised, and never turns an install that
            # went on into a refusal. The scratch folder is private (0700) under TMPDIR.
            pass


def _write_registry_tree(scratch: Path, tree: Path, records: dict) -> None:
    for name, (mode, _sha) in sorted(records.items()):
        if mode in ("120000", "160000"):
            raise SourceRefused("registry_link_refused", name)
    chosen = {name: record for name, record in records.items()
              if name.split("/", 1)[0] in _REGISTRY_AREAS and "/" in name}
    if len(chosen) > _MAX_REGISTRY_FILES:
        raise SourceRefused("registry_too_large")
    _refuse_scripts(chosen, ())
    os.mkdir(tree, 0o700)
    for name in sorted(chosen):
        try:
            _require_path(name, _REGISTRY_SEGMENT)
        except SourceRefused:
            raise SourceRefused("source_path_escapes", name) from None
    _require_portable(sorted(chosen))
    total = 0
    for name, (mode, _sha) in sorted(chosen.items()):
        if mode not in ("100644", "100755"):
            # Defence only: git lists no other mode under these areas once links and submodules are refused.
            raise SourceRefused("source_not_regular", name)
        size_text = _git(scratch, "cat-file", "-s", f"HEAD:{name}")
        if not size_text.strip().isdigit() or int(size_text) > _MAX_BLOB:
            raise SourceRefused("registry_too_large", name)
        blob = _git(scratch, "cat-file", "blob", f"HEAD:{name}", limit=_MAX_BLOB)
        total += len(blob)
        if total > _MAX_REGISTRY_BYTES:
            raise SourceRefused("registry_too_large")
        folder = tree
        for part in name.split("/")[:-1]:
            folder = folder / part
            if not os.path.lexists(folder):
                os.mkdir(folder, 0o700)
        fd = os.open(folder / name.rsplit("/", 1)[-1],
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            view = memoryview(blob)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)


def _require_portable(names: list) -> None:
    """Refuse a name that is another file, or no plain file, on another system.

    Two names that differ only by case are one file on a macOS or Windows disk, so what was checked would not
    be what is read; Windows drops a trailing dot and opens a device for ``nul.json``; ``.git`` is git's own.
    ``names`` have passed ``_require_path``, so they are ASCII and hold no colon and no backslash.
    """
    spelled: dict = {}
    for name in names:
        at = ""
        for part in name.split("/"):
            low = part.lower()
            at = f"{at}/{part}"
            if (part.endswith(".") or low == ".git" or low.split(".", 1)[0] in _DEVICE_NAMES
                    or spelled.setdefault(at.lower(), at) != at):
                raise SourceRefused("source_path_escapes", name)


def _require_published(scratch: Path, source: str, commit: str) -> None:
    """Refuse a commit that no ref of ``_PUBLISHED_REFS`` holds, read by name from the registry itself."""
    specs = []
    for position, ref in enumerate(_PUBLISHED_REFS):
        target = f"refs/published/{position}"
        specs.append(f"+{ref}:{target}/*" if ref.endswith("/*") else f"+{ref}:{target}")
    # A published ref brings what the commit does not already hold: measured before that fetch as well.
    globs = [f"--glob={ref}" for ref in _PUBLISHED_REFS if ref.endswith("/*")]
    names = [ref for ref in _PUBLISHED_REFS if not ref.endswith("/*")]
    _require_fetch_size(scratch, source, [*names, f"^{commit}"], "registry_too_large", globs)
    _git(scratch, "fetch", "--upload-pack", _upload(scratch), "--no-tags", "--no-recurse-submodules", "--",
         source, *specs, protocol="file")
    holding = _git(scratch, "for-each-ref", "--contains", commit, "--format=%(refname)", "refs/published/")
    if not holding.strip():
        raise SourceRefused("registry_commit_not_published")


def _require_fetch_size(scratch: Path, source: str, revisions: list, over: str, globs: list = ()) -> None:
    """Refuse ``over`` when the objects ``revisions`` reach in the bare ``source`` pass ``_MAX_FETCH_BYTES``.

    ``revisions`` are full commit ids (``^`` marks one left out) and fixed ref names, never a person's text;
    ``globs`` are ``--glob=`` options for ref patterns. A source that cannot answer refuses
    ``source_unavailable``, as the fetch itself would."""
    used = _git(scratch, "--git-dir", source, "rev-list", "--objects", "--disk-usage", *globs,
                "--end-of-options", *revisions, limit=64)
    if not used.strip().isdigit():
        raise SourceRefused("source_unavailable")
    if int(used) > _MAX_FETCH_BYTES:
        raise SourceRefused(over)


def _upload(scratch: Path) -> str:
    # git runs --upload-pack through a shell. Every part is quoted, so a hooks
    # path that contains a semicolon, a space, a quote or a dollar sign stays data.
    # This end reads the source with the source's own configuration, so it may start no transport at all (the
    # assignment in front). --strict: without it a repository at <source>/.git is served in place of <source>,
    # which is the one that was measured. A pack bitmap is the source's own claim of what a commit holds: with
    # it, more can be sent than was measured, so what is sent is found by walking the objects.
    return "GIT_ALLOW_PROTOCOL= " + " ".join(shlex.quote(part) for part in (
        _GIT, "-c", f"core.hooksPath={scratch / 'hooks'}", "-c", "core.fsmonitor=",
        "-c", "core.sshCommand=", "-c", "pack.useBitmaps=false", "upload-pack", "--strict"))


def _require_commit(commit: object) -> None:
    """A full commit id only. A branch, a tag and a short id are the same refusal."""
    if type(commit) is not str or _COMMIT.fullmatch(commit) is None:
        raise SourceRefused("source_commit_refused")


def _require_path(path: object, segment: re.Pattern = _SEGMENT) -> None:
    if type(path) is not str or not path or len(path) > 512 or "\\" in path or path.startswith("/"):
        raise SourceRefused("source_path_escapes")
    parts = path.split("/")
    if any(segment.fullmatch(part) is None or part in (".", "..") for part in parts):
        raise SourceRefused("source_path_escapes")


def _require_local(repository: object, pattern: re.Pattern = _ABS) -> Path:
    if type(repository) is not str or not repository or "\x00" in repository or "\n" in repository:
        raise SourceRefused("source_not_local")
    lowered = repository.lower()
    if ("://" in repository or lowered.startswith("git@") or lowered.startswith("ssh:")
            or lowered.startswith("http:") or lowered.startswith("https:")):
        raise SourceRefused("source_network_refused")
    if (not repository.startswith("/") or repository.startswith("-") or pattern.fullmatch(repository) is None
            or "/../" in repository + "/" or "/./" in repository + "/"):
        raise SourceRefused("source_not_local")
    current = Path("/")
    for part in repository.split("/")[1:]:
        if part in ("", ".", ".."):
            raise SourceRefused("source_not_local")
        current = current / part
        try:
            linked, present = current.is_symlink(), current.exists()
        except OSError:  # a name too long, or a folder that may not be searched
            raise SourceRefused("source_unavailable") from None
        if linked:
            raise SourceRefused("source_not_local")
        if not present:
            raise SourceRefused("source_unavailable")
    if not current.is_dir():
        raise SourceRefused("source_unavailable")
    return current


def _make_scratch() -> Path:
    raw = os.environ.get("TMPDIR") or "/tmp"
    parent = Path(raw)
    # A relative TMPDIR is refused: git runs in other folders than this one, so it would name another place there.
    try:
        usable = parent.is_absolute() and not parent.is_symlink() and parent.is_dir()
    except OSError:
        usable = False
    if not usable:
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
    except BaseException as exc:  # an interrupt too: no caller knows the folder yet, so none could remove it
        try:
            _remove_tree(path)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise SourceRefused("source_unavailable") from None
        raise
    return path


def _env(scratch: Path, protocol: str = "") -> dict:
    """A git environment with no user config and no prompt. Nothing is inherited.

    ``protocol`` is the one protocol git may use; by default none. A step that reads the source reads its
    configuration too, and a source that says it is a partial clone names the remote, and the command, that a
    missing object is asked from: a git older than ``GIT_NO_LAZY_FETCH`` would run that command.
    """
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(scratch / "home"),
        "TMPDIR": str(scratch / "tmp"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_COUNT": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": protocol,
        # The source's refs/replace stand in for objects when it is measured, and not when it is fetched.
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "LC_ALL": "C",
        "LANG": "C",
    }


def _run(args: list[str], scratch: Path, *, cwd: Path | None = None, limit: int = _MAX_LISTING,
         protocol: str = "", over: str = "source_unavailable") -> bytes:
    try:
        proc = subprocess.Popen(
            args, cwd=str(cwd or scratch / "repo"), env=_env(scratch, protocol), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    except OSError:
        raise SourceRefused("source_unavailable") from None
    try:
        out = _read_step(proc, limit, over)
    except OSError:  # a pipe that failed while it was read
        _kill(proc)
        raise SourceRefused("source_unavailable") from None
    except BaseException:
        _kill(proc)
        raise
    finally:
        for stream in (proc.stdout, proc.stderr):
            stream.close()
    if proc.returncode != 0:
        raise SourceRefused("source_unavailable")
    return out


def _read_step(proc: subprocess.Popen, limit: int, over: str) -> bytes:
    """The step's output, read as it comes: at most ``limit`` bytes of it and ``_MAX_STDERR`` of its error text.

    One byte past a figure refuses at once (``over`` for the output: a registry says it is too large, not
    unreachable; ``source_unavailable`` for the error text), and so does a step still running after
    ``_STEP_SECONDS``. The caller ends the step on any refusal. Nothing past a figure is ever held."""
    deadline = time.monotonic() + _STEP_SECONDS
    figures = {proc.stdout.fileno(): limit, proc.stderr.fileno(): _MAX_STDERR}
    held = {fd: bytearray() for fd in figures}
    with selectors.DefaultSelector() as watch:
        for fd in figures:
            watch.register(fd, selectors.EVENT_READ)
        while watch.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise SourceRefused("source_unavailable")
            for key, _events in watch.select(left):
                # Never more than one byte past the figure: that byte is what proves the step went over.
                chunk = os.read(key.fd, min(_READ_CHUNK, figures[key.fd] + 1 - len(held[key.fd])))
                if not chunk:
                    watch.unregister(key.fd)
                    continue
                held[key.fd] += chunk
                if len(held[key.fd]) > figures[key.fd]:
                    raise SourceRefused(over if key.fd == proc.stdout.fileno() else "source_unavailable")
    try:
        proc.wait(timeout=max(deadline - time.monotonic(), 0))
    except subprocess.TimeoutExpired:
        raise SourceRefused("source_unavailable") from None
    return bytes(held[proc.stdout.fileno()])


def _kill(proc: subprocess.Popen) -> None:
    """End the step's process group and close its pipes; its output is not read any further."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    for stream in (proc.stdout, proc.stderr):
        try:
            stream.close()
        except OSError:
            pass
    try:
        proc.wait(timeout=_END_WAIT_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _git(scratch: Path, *args: str, limit: int = _MAX_LISTING, protocol: str = "",
         over: str = "source_unavailable") -> bytes:
    hooks = str(scratch / "hooks")
    return _run([
        _GIT, "-c", "maintenance.auto=false", "-c", f"core.hooksPath={hooks}",
        "-c", "core.fsmonitor=", "-c", "core.sshCommand=", "-c", "core.autocrlf=false",
        *args,
    ], scratch, limit=limit, protocol=protocol, over=over)


def _pin(scratch: Path, source: str, commit: str, *, over: str = "source_unavailable",
         bad_name: str = "source_unavailable") -> dict:
    """Fetch ``commit`` alone from the local bare ``source``, prove HEAD is it, return its listing."""
    _git(scratch, "init", "--quiet", "--template", str(scratch / "template"), "-b", "scratch")
    bare_text = _git(scratch, "--git-dir", source, "rev-parse", "--is-bare-repository")
    if bare_text != b"true\n":
        raise SourceRefused("source_not_local")
    _require_fetch_size(scratch, source, [commit], over)
    _git(scratch, "fetch", "--upload-pack", _upload(scratch), "--no-tags", "--no-recurse-submodules", "--",
         source, commit, protocol="file")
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
    listing = _git(scratch, "ls-tree", "-r", "-z", "HEAD", limit=_MAX_LISTING, over=over)
    return _records(listing, bad_name)


def _fetch(scratch: Path, bare: Path, commit: str, path: str, expected: str, install_scripts: tuple) -> bytes:
    records = _pin(scratch, str(bare), commit)
    _refuse_scripts(records, install_scripts)
    _refuse_symlinks(scratch, records)
    found = records.get(path)
    if found is None:
        raise SourceRefused("source_unavailable")
    mode, _sha = found
    if mode == "120000":
        raise SourceRefused("source_symlink_escapes")
    if mode not in ("100644", "100755"):
        raise SourceRefused("source_not_regular")
    size_text = _git(scratch, "cat-file", "-s", f"HEAD:{path}")
    try:
        size = int(size_text.strip())
    except ValueError:
        raise SourceRefused("source_unavailable") from None
    if size > _MAX_BLOB or size < 0:
        raise SourceRefused("source_unavailable")
    blob = _git(scratch, "cat-file", "blob", f"HEAD:{path}", limit=_MAX_BLOB + 1)
    if len(blob) != size or hashlib.sha256(blob).hexdigest() != expected:
        raise SourceRefused("source_digest_mismatch")
    return blob


def _records(listing: bytes, bad_name: str = "source_unavailable") -> dict:
    found = {}
    for record in listing.split(b"\0"):
        if not record:
            continue
        try:
            text = record.decode("utf-8")
            mode, rest = text.split(" ", 1)
            _kind, rest = rest.split(" ", 1)
            _sha, name = rest.split("\t", 1)
        except UnicodeDecodeError:
            raise SourceRefused(bad_name, "a file name that is not text") from None
        except ValueError:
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
            raise SourceRefused("source_install_script", name)


def _refuse_symlinks(scratch: Path, records: dict) -> None:
    links = [name for name, (mode, _sha) in records.items() if mode == "120000"]
    if len(links) > _MAX_LINKS:
        raise SourceRefused("source_unavailable")
    # Every target is read before any is followed: a link may pass through another one of the tree.
    targets = {name: _link_target(scratch, name) for name in links}
    if any(_leaves_tree(name, targets) for name in links):
        raise SourceRefused("source_symlink_escapes")


def _link_target(scratch: Path, name: str) -> str:
    """The text of the link at ``name``; refuses one that is absolute on any system or is not text."""
    target = _git(scratch, "cat-file", "blob", f"HEAD:{name}", limit=4096)
    try:
        text = target.decode("utf-8")
    except UnicodeDecodeError:
        raise SourceRefused("source_symlink_escapes") from None
    if "\x00" in text or text.startswith("/") or _WINDOWS_TARGET.match(text) is not None:
        raise SourceRefused("source_symlink_escapes")
    return text


def _leaves_tree(name: str, targets: dict) -> bool:
    """Whether following ``name`` part by part, through each link met on the way, ever stands above the tree.

    ``..`` after a link goes up from where that link leads, not from where it stands, so the text alone does not
    say where a link ends. A link that is not at its end after ``_MAX_LINK_STEPS`` parts is taken as leaving, and
    so, at once, is one with as many parts ahead as steps left: it cannot reach its end, and a link that adds
    thousands of parts at each step is not followed through them.
    """
    at: list = []
    ahead = name.split("/")[::-1]
    for step in range(_MAX_LINK_STEPS):
        if not ahead:
            return False
        if len(ahead) >= _MAX_LINK_STEPS - step:
            return True
        part = ahead.pop()
        if part in ("", "."):
            continue
        if part == "..":
            if not at:
                return True
            at.pop()
            continue
        here = f"{at[-1]}/{part}" if at else part
        if here in targets:
            ahead += targets[here].split("/")[::-1]
        else:
            at.append(here)
    return True


def _remove_tree(path: Path) -> None:
    """Remove a scratch tree. A symlink is unlinked and not followed.

    An entry that cannot be removed never keeps the others: they go, and then the first error is raised."""
    if not os.path.lexists(path):
        return
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        os.unlink(path)
        return
    failed = None
    for name in os.listdir(path):
        try:
            _remove_tree(path / name)
        except OSError as exc:
            failed = exc if failed is None else failed
    if failed is not None:
        raise failed
    os.rmdir(path)
