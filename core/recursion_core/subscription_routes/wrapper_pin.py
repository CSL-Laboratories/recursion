"""Pins for wrapper routes (CSL-786, candidate).

The owner's 2026-11-09 call, beside the floor table on recursion #323 (CSL-732).
That table's Measured help column already records which builds have a measured
``--help``; this module does not repeat it.

* Pi, Hermes and Cursor run as beta only when the launcher script and every
  installed package file match a pin. A different script, a changed file, an
  extra file or a missing file refuses ``wrapper_pin_mismatch`` until the pin
  is replaced.
* A symlink in the package tree is followed and what it resolves to is hashed:
  a file link by the target's bytes, a directory link by walking the target
  tree. The link itself (its text and where it resolves) is in the manifest
  too. A link that resolves outside the install root refuses
  ``package_link_outside_root`` unless the caller lists the target in
  ``allowed_link_targets`` or passes ``full_access_acknowledged=True``. A
  dangling link refuses ``package_link_dangling``.
* The install root must be absolute (``install_root_not_absolute``), the
  manifest must hold at least one file (``package_manifest_empty``) and the
  launcher must resolve to a file under the install root
  (``launcher_outside_root``). These hold when measuring and when verifying.
* Antigravity CLI (``agy``) runs as beta when the version and the sha256 of
  the ``agy`` binary and of its launcher match a pin. Package files are not
  part of that pin. Antigravity CLI is the Google route; the Gemini CLI route
  was dropped by owner call (README).
* T3 Code is background only: no route and no pin.

Nothing here executes a launcher, binary or package file. Hashes are of
bytes on disk. No network call. ``allowed_link_targets`` and
``full_access_acknowledged`` are explicit arguments: nothing here reads a
config file, the environment, a keyring or a prompt.
"""

from __future__ import annotations

import hashlib
import ntpath
import os
import stat
from dataclasses import dataclass
from itertools import islice

__all__ = [
    "PACKAGE_WRAPPER_ENGINES",
    "AntigravityPin",
    "PackagePin",
    "WrapperInstall",
    "WrapperPinRefused",
    "check_link_requirements",
    "measure_antigravity_pin",
    "measure_package_pin",
    "verify_antigravity_pin",
    "verify_package_pin",
]

PACKAGE_WRAPPER_ENGINES = frozenset({"pi", "hermes", "cursor"})
_MAX_FILES = 100_000
_MAX_FILE_BYTES = 32 * 1024 * 1024
_MAX_DEPTH = 200
_HEX64 = set("0123456789abcdef")


class WrapperPinRefused(Exception):
    """The installed wrapper does not match the pin, or the pin is not usable."""

    def __init__(self, cause: str, detail: str = "") -> None:
        super().__init__(cause + (f" ({detail})" if detail else ""))
        self.cause, self.detail = cause, detail


@dataclass(frozen=True)
class PackagePin:
    """sha256 of the launcher script, and of each installed package file.

    ``package_files`` is ``(relative posix path, sha256)`` sorted by path and
    is never empty. A regular file's row is the sha256 of its bytes. A file
    symlink's row covers the link text, where it resolves and the target's
    bytes. A directory symlink has a row for the link itself and one row for
    each file under the tree it resolves to. Callers build this with
    ``measure_package_pin`` rather than by hashing files themselves.
    """

    launcher_sha256: str
    package_files: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class WrapperInstall:
    """Where the launcher and the package tree are, plus the pin they must match."""

    launcher_path: str
    install_root: str
    pin: PackagePin


@dataclass(frozen=True)
class AntigravityPin:
    """Version plus sha256 of the ``agy`` binary and of its launcher.

    Package files are intentionally absent: a sibling file can change without
    retiring this pin. The version is the string the caller states; this
    module does not run ``agy`` to read it.
    """

    version: str
    binary_sha256: str
    launcher_sha256: str


def _absolute(path: object) -> bool:
    if type(path) is not str or "\0" in path or not os.path.isabs(path):
        return False
    if os.path is ntpath:
        drive, tail = ntpath.splitdrive(path)
        if not drive or ":" in tail or drive.startswith(("\\\\?", "\\\\.")):
            return False
        path = tail.replace("\\", "/")
    return ".." not in path.split("/")


def check_link_requirements(allowed_link_targets: object, full_access_acknowledged: object) -> tuple[str, ...]:
    """Validate the two caller inputs, fail closed, and return the allowed targets as a sorted tuple.

    ``allowed_link_targets`` is a tuple or frozenset of absolute, normalised real paths other than
    filesystem roots. ``full_access_acknowledged`` counts only as the bool ``True``; any non-bool refuses.
    """

    if type(full_access_acknowledged) is not bool:  # "true", 1 and the like are not an acknowledgment
        raise WrapperPinRefused("route_full_access_malformed", "")
    if type(allowed_link_targets) is not tuple and type(allowed_link_targets) is not frozenset:
        raise WrapperPinRefused("requirements_malformed", "allowed_link_targets")
    for target in allowed_link_targets:
        if (not _absolute(target)
                or os.path.dirname(target) == target or ntpath.dirname(target) == target
                or os.path.normpath(target) != target):
            raise WrapperPinRefused("requirements_malformed", "allowed_link_targets")
    return tuple(sorted(allowed_link_targets))


def measure_package_pin(
    launcher_path: str,
    install_root: str,
    *,
    allowed_link_targets: tuple[str, ...] | frozenset[str] = (),
    full_access_acknowledged: bool = False,
) -> PackagePin:
    """Hash the launcher and every file under ``install_root``. Does not execute them.

    Links are followed and their resolved contents hashed. A link that leaves the install root
    refuses unless its real target is, or is under, an entry of ``allowed_link_targets``, or
    ``full_access_acknowledged`` is ``True``.
    """

    return _measure_package_pin(launcher_path, install_root, allowed_link_targets=allowed_link_targets,
                                full_access_acknowledged=full_access_acknowledged, require_owned=False)


def _measure_package_pin(launcher_path, install_root, *, allowed_link_targets,
                         full_access_acknowledged, require_owned):
    # Offline measurement can inspect an unsafe install. Route verification also
    # requires every visited path to satisfy the existing launch ownership rules.
    allowed = check_link_requirements(allowed_link_targets, full_access_acknowledged)
    if not _absolute(install_root):
        raise WrapperPinRefused("install_root_not_absolute", "")
    files = _manifest(install_root, allowed, full_access_acknowledged is True, require_owned=require_owned)
    if not files:
        raise WrapperPinRefused("package_manifest_empty", "")
    return PackagePin(_hash_launcher(launcher_path, install_root, require_owned=require_owned), files)


def verify_package_pin(
    engine: str,
    install: WrapperInstall,
    *,
    allowed_link_targets: tuple[str, ...] | frozenset[str] = (),
    full_access_acknowledged: bool = False,
) -> PackagePin:
    """Raise ``WrapperPinRefused`` unless ``install`` matches a fresh measurement."""

    if type(engine) is not str or engine not in PACKAGE_WRAPPER_ENGINES:
        raise WrapperPinRefused("wrapper_pin_not_applicable", engine if type(engine) is str else "")
    if type(install) is not WrapperInstall or type(install.pin) is not PackagePin:
        raise WrapperPinRefused("wrapper_pin_missing", str(engine))
    _check_hex(install.pin.launcher_sha256, "launcher")
    if type(install.pin.package_files) is not tuple or len(install.pin.package_files) > _MAX_FILES:
        raise WrapperPinRefused("wrapper_pin_malformed", "package_files")
    if not install.pin.package_files:
        raise WrapperPinRefused("package_manifest_empty", "")
    previous = ""
    for row in install.pin.package_files:
        if type(row) is not tuple or len(row) != 2:
            raise WrapperPinRefused("wrapper_pin_malformed", "path")
        rel, digest = row
        if (type(rel) is not str or rel <= previous or any(not _component(part) for part in rel.split("/"))):
            raise WrapperPinRefused("wrapper_pin_malformed", "path")
        previous = rel
        _check_hex(digest, rel)
    measured = _measure_package_pin(
        install.launcher_path, install.install_root,
        allowed_link_targets=allowed_link_targets, full_access_acknowledged=full_access_acknowledged,
        require_owned=True,
    )
    if measured.launcher_sha256 != install.pin.launcher_sha256.lower():
        raise WrapperPinRefused("wrapper_pin_mismatch", "launcher")
    if measured.package_files != install.pin.package_files:
        raise WrapperPinRefused("wrapper_pin_mismatch", _first_package_diff(measured.package_files, install.pin.package_files))
    return measured


def measure_antigravity_pin(version: str, binary_path: str, launcher_path: str) -> AntigravityPin:
    """Hash the ``agy`` binary and its launcher. Does not hash a package tree and does not run ``agy``."""

    return AntigravityPin(_version(version), _hash_target(binary_path, "binary"), _hash_target(launcher_path, "launcher"))


def verify_antigravity_pin(
    version: str, binary_path: str, launcher_path: str, pin: AntigravityPin
) -> AntigravityPin:
    """Raise ``WrapperPinRefused`` unless version, binary and launcher match ``pin``."""

    if type(pin) is not AntigravityPin:
        raise WrapperPinRefused("wrapper_pin_missing", "antigravity")
    _version(pin.version)
    _check_hex(pin.binary_sha256, "binary")
    _check_hex(pin.launcher_sha256, "launcher")
    measured = AntigravityPin(_version(version), _hash_target(binary_path, "binary", require_owned=True),
                              _hash_target(launcher_path, "launcher", require_owned=True))
    if measured.version != pin.version:
        raise WrapperPinRefused("wrapper_pin_mismatch", "version")
    if measured.binary_sha256 != pin.binary_sha256.lower():
        raise WrapperPinRefused("wrapper_pin_mismatch", "binary")
    if measured.launcher_sha256 != pin.launcher_sha256.lower():
        raise WrapperPinRefused("wrapper_pin_mismatch", "launcher")
    return measured


def _check_hex(digest: object, detail: str) -> None:
    if type(digest) is not str or len(digest) != 64 or any(char not in _HEX64 for char in digest):
        raise WrapperPinRefused("wrapper_pin_malformed", detail)


def _version(version: object) -> str:
    if type(version) is not str or not version.strip() or not version.isprintable():
        raise WrapperPinRefused("wrapper_version_malformed", "")
    return version.strip()


def _is_reparse_point(info: os.stat_result) -> bool:
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if not flag:
        return False
    return bool(getattr(info, "st_file_attributes", 0) & flag)


def _resolve_file(path: str, detail: str, require_owned: bool) -> tuple[str, os.stat_result]:
    missing = "wrapper_launcher_missing" if detail == "launcher" else "wrapper_file_missing"
    if not _absolute(path):
        raise WrapperPinRefused(missing, detail)
    try:
        info = os.lstat(path)
        if _is_reparse_point(info) and not stat.S_ISLNK(info.st_mode):
            raise WrapperPinRefused(missing, detail)
        if require_owned:
            _require_owned_path(path, directory=False, detail=detail)
        real = os.path.realpath(path)
        target = os.stat(path) if stat.S_ISLNK(info.st_mode) else info
        if not stat.S_ISREG(target.st_mode) or _is_reparse_point(target):
            raise WrapperPinRefused(missing, detail)
        return real, target
    except (OSError, ValueError, RecursionError):
        raise WrapperPinRefused(missing, detail) from None


def _hash_launcher(path: str, install_root: str, *, require_owned: bool = False) -> str:
    if not _absolute(path):
        raise WrapperPinRefused("wrapper_launcher_missing", "launcher")
    real, target = _resolve_file(path, "launcher", require_owned)
    if not _absolute(install_root):
        raise WrapperPinRefused("install_root_not_absolute")
    try:
        root = os.path.realpath(install_root)
    except (OSError, ValueError, RecursionError):
        raise WrapperPinRefused("wrapper_install_missing") from None
    if not _within(real, root):
        raise WrapperPinRefused("launcher_outside_root", "")
    return _hash_regular(real, "launcher", info=target, original=path)


def _hash_target(path: str, detail: str, *, require_owned: bool = False) -> str:
    real, target = _resolve_file(path, detail, require_owned)
    return _hash_regular(real, detail, info=target, original=path)


_RAW_OPEN = os.open


def _open_regular(path: str, flags: int) -> int:
    extra = (getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOCTTY", 0))
    return _RAW_OPEN(path, flags | extra)  # a link put in place since the check fails here; a FIFO cannot block


def _same_file(before, after) -> bool:
    return (os.path.samestat(before, after) and before.st_mode == after.st_mode
            and before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ctime_ns == after.st_ctime_ns and not _is_reparse_point(after))


def _hash_regular(path: str, detail: str, *, info=None, original=None) -> str:
    """Hash a regular file. ``_manifest`` resolves a symlink before it calls this."""

    missing = "wrapper_launcher_missing" if detail == "launcher" else "wrapper_file_missing"
    if not _absolute(path):
        raise WrapperPinRefused(missing, detail)
    digest = hashlib.sha256()
    total = 0
    try:
        if info is None:
            info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or _is_reparse_point(info):
            raise WrapperPinRefused(missing, detail)
        if info.st_size > _MAX_FILE_BYTES:
            raise WrapperPinRefused("wrapper_file_too_large", detail)
        with open(path, "rb", opener=_open_regular) as handle:
            if not _same_file(info, os.fstat(handle.fileno())):
                raise WrapperPinRefused(missing, detail)
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_FILE_BYTES:
                    raise WrapperPinRefused("wrapper_file_too_large", detail)
                digest.update(chunk)
            if (total != info.st_size or not _same_file(info, os.fstat(handle.fileno()))
                    or not _same_file(info, os.stat(original or path, follow_symlinks=original is not None))):
                raise WrapperPinRefused("wrapper_tree_unreadable", detail)
    except (OSError, ValueError, RecursionError):  # never echo the full path
        raise WrapperPinRefused("wrapper_tree_unreadable", detail) from None
    return digest.hexdigest()


def _require_owned_path(path: str, *, directory: bool, detail: str) -> None:
    from recursion_core.child_env.policy import _unsafe_dir, _unsafe_file

    try:
        cause = (_unsafe_dir if directory else _unsafe_file)(path)
    except (OSError, ValueError, TypeError, RecursionError):
        raise WrapperPinRefused("wrapper_tree_unreadable", detail) from None
    if cause is not None:
        # The package-relative name and child_env's cause, as the other wrapper refusals name a path.
        raise WrapperPinRefused("wrapper_path_unsafe", f"{detail or '.'}: {cause}")


def _manifest(install_root: str, allowed: tuple[str, ...], full_access: bool,
              *, require_owned: bool = False) -> tuple[tuple[str, str], ...]:
    if not require_owned:
        return _manifest_walk(install_root, allowed, full_access, require_owned=False)
    # One owned-chain scope per walk: a directory's chain is walked once for it and all its files, from a dict
    # that ends with this call (never a cache that outlives it in the long-lived daemon).
    from recursion_core.child_env.policy import owned_chain_scope

    with owned_chain_scope():
        return _manifest_walk(install_root, allowed, full_access, require_owned=True)


def _manifest_walk(install_root: str, allowed: tuple[str, ...], full_access: bool,
                   *, require_owned: bool = False) -> tuple[tuple[str, str], ...]:
    if not _absolute(install_root):
        raise WrapperPinRefused("wrapper_install_missing", "")
    try:
        root_info = os.lstat(os.path.normpath(install_root))
        real_root = os.path.realpath(install_root)
    except (OSError, ValueError, RecursionError):
        raise WrapperPinRefused("wrapper_install_missing") from None
    if not stat.S_ISDIR(root_info.st_mode) or _is_reparse_point(root_info):
        raise WrapperPinRefused("wrapper_install_missing", "")
    if os.path.dirname(real_root) == real_root:
        raise WrapperPinRefused("wrapper_path_escapes")
    if require_owned and install_root != real_root:
        _require_owned_path(install_root, directory=True, detail="")
    rows: list[tuple[str, str]] = []
    count = 0
    # (directory to list, relative prefix, real paths of the directories being walked above it).
    # A directory link back to one of those is a cycle: the link is recorded and not entered,
    # because that directory's files are already being hashed by the walk it is part of.
    pending = [(real_root, "", (real_root,), root_info)]
    while pending:
        directory, prefix, above, expected = pending.pop()
        if len(above) > _MAX_DEPTH:
            raise WrapperPinRefused("wrapper_tree_too_deep", prefix.rstrip("/"))
        if require_owned:
            _require_owned_path(directory, directory=True, detail=prefix.rstrip("/"))  # includes empty directories
        try:
            _check_directory(directory, expected, prefix)
            with os.scandir(directory) as entries:
                names = [entry.name for entry in islice(entries, _MAX_FILES - count + 1)]
            if count + len(names) > _MAX_FILES:
                raise WrapperPinRefused("wrapper_tree_too_large", str(_MAX_FILES + 1))
            names.sort()
            _check_directory(directory, expected, prefix)
        except OSError:
            raise WrapperPinRefused("wrapper_tree_unreadable", prefix.rstrip("/")) from None
        for name in names:
            rel = _relative_name(prefix, name)
            path = os.path.join(directory, name)
            count += 1
            try:
                info = os.lstat(path)
            except OSError:
                raise WrapperPinRefused("wrapper_tree_unreadable", rel) from None
            mode = info.st_mode
            if stat.S_ISLNK(mode) or _is_reparse_point(info):
                try:
                    real = os.path.realpath(path)
                    target = os.lstat(real)
                    target_mode = target.st_mode
                    if stat.S_ISLNK(target_mode) or _is_reparse_point(target):
                        raise WrapperPinRefused("package_link_dangling", rel)
                except (OSError, ValueError, RecursionError):  # nothing there, or a link loop
                    raise WrapperPinRefused("package_link_dangling", rel) from None
                inside = _within(real, real_root)
                if not inside and not full_access and not any(_within(real, base) for base in allowed):
                    raise WrapperPinRefused("package_link_outside_root", rel)
                # The link itself: its text and its target path. Retargeting it changes the pin
                # even when the new target holds the same bytes.
                where = "in:" + os.path.relpath(real, real_root) if inside else "out:" + real
                try:
                    link_text = os.readlink(path)
                    if not os.path.samestat(target, os.stat(path)):
                        raise WrapperPinRefused("wrapper_tree_unreadable", rel)
                except OSError:
                    raise WrapperPinRefused("wrapper_package_not_a_file", rel) from None
                link = os.fsencode(link_text) + b"\x00" + os.fsencode(where)
                if stat.S_ISDIR(target_mode):
                    if require_owned:
                        _require_owned_path(path, directory=True, detail=rel)
                    if real in above:
                        rows.append((rel, _link_digest(b"link-cycle", link)))
                        continue
                    rows.append((rel, _link_digest(b"link-dir", link)))
                    pending.append((real, rel + "/", above + (real,), target))
                elif stat.S_ISREG(target_mode):
                    if require_owned:
                        _require_owned_path(path, directory=False, detail=rel)
                    digest = _hash_regular(real, rel, info=target)
                    rows.append((rel, _link_digest(b"link-file", link + b"\x00" + digest.encode())))
                else:
                    raise WrapperPinRefused("wrapper_package_not_a_file", rel)
            elif stat.S_ISDIR(mode):
                pending.append((path, rel + "/", above + (path,), info))
            elif stat.S_ISREG(mode):
                if require_owned:
                    _require_owned_path(path, directory=False, detail=rel)
                rows.append((rel, _hash_regular(path, rel, info=info)))
            else:
                raise WrapperPinRefused("wrapper_package_not_a_file", rel)
        _check_directory(directory, expected, prefix)
    _check_directory(os.path.normpath(install_root), root_info, "")
    rows.sort()
    return tuple(rows)


def _check_directory(path, expected, prefix):
    try:
        if _same_file(expected, os.lstat(path)):
            return
    except OSError:
        pass
    raise WrapperPinRefused("wrapper_tree_unreadable", prefix.rstrip("/"))


def _link_digest(kind: bytes, body: bytes) -> str:
    return hashlib.sha256(kind + b"\x00" + body).hexdigest()


def _within(real: str, root: str) -> bool:
    """True when ``real`` is ``root`` or inside it."""

    if not _absolute(real) or not _absolute(root):
        return False
    if os.name == "nt":
        real, root = os.path.normcase(real), os.path.normcase(root)
    base = root.rstrip(os.sep)
    return real == base or real.startswith(base + os.sep)


def _component(name: str) -> bool:
    return (type(name) is str and name not in ("", ".", "..")
            and not any(ch in name for ch in ("/", "\\", ":", "\0")))


def _relative_name(prefix: str, name: str) -> str:
    if not _component(name):
        raise WrapperPinRefused("wrapper_path_escapes", "")
    return prefix + name


def _first_package_diff(
    measured: tuple[tuple[str, str], ...], pinned: tuple[tuple[str, str], ...]
) -> str:
    got = dict(measured)
    want = dict(pinned)
    for path in sorted(set(got) | set(want)):
        if got.get(path) != want.get(path):
            return path
    return "package"
