"""State directory under ``%LOCALAPPDATA%\\Recursion``.

The directory is created with a protected DACL that grants the current user SID
only. An existing directory is kept only when its owner SID is that user; a
different owner is ``owner_mismatch`` and is not rewritten. Any reparse point
on the chain (a junction or any other link) is refused before a create or a
security write, so the call does not follow the link.

The chain is walked by handle. The drive root is opened by its path, and each
later name is opened relative to the handle of the folder above it, never by a
full path again, and without following a reparse point at that name. The state
directory is created relative to the held handle of its parent, and its DACL is
read and repaired through its own handle. A folder swapped for a link after it
was checked therefore cannot redirect a later step. A repair writes the DACL
only: the owner is set when the object is created, never rewritten after.

Decisions live here. The Windows calls live in ``_api`` and are loaded only for
a real Windows backend; ``fake.RecordingFake`` has the same methods.
"""
from __future__ import annotations

import os
import re

from recursion_core.control._lazy_record import lazy_dataclass

STATE_NAME = "Recursion"
# The spelling Windows prints. It also reads ``S-1-1-00`` as ``S-1-1-0`` and a number over 32 bits as 4294967295.
_SID = re.compile(r"S-1-(?:0|[1-9][0-9]{0,9})(?:-(?:0|[1-9][0-9]{0,9})){1,15}", re.IGNORECASE)
# MCP reads group 1 at successive offsets. user_only_dacl uses fullmatch for the entire DACL body.
_ACE = re.compile(r"\(([^()]+)\)")
_DEVICE = re.compile(r"CON|PRN|AUX|NUL|(?:COM|LPT)[1-9\xb9\xb2\xb3]|CONIN\$|CONOUT\$")
_BANNED_ACCOUNTS = frozenset({"WD", "AU", "S-1-1-0", "S-1-5-11"})
# FILE_ALL_ACCESS, the rights of the one ACE: its SDDL code, and the number an SDDL string may spell instead.
FULL_ACCESS_CODE = "FA"
FULL_ACCESS_MASK = 0x1F01FF
# What an ACE may say about inheritance and still grant on the object itself. Not IO, not ID.
_OWN_ACE_FLAGS = frozenset({"OI", "CI", "NP"})


class Win32Refused(Exception):
    """A typed refusal. ``reason`` is a stable code, not a path and not a SID value beyond the code."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class SharingViolation(OSError):
    """The lock file is already held: its byte lock is taken through another handle."""


@lazy_dataclass(frozen=True)
class Probe:
    """What an opened object is, read through its handle, never following a reparse point.

    ``owner`` and ``dacl`` are ``None`` when security was not read (a reparse
    point is reported as such without a security read).
    """

    is_dir: bool
    is_reparse: bool
    owner: str | None
    dacl: str | None


def is_canonical_sid(sid: object) -> bool:
    """True for an exact ``str`` spelling a SID as Windows prints it, so that text and account are one to one."""

    return (type(sid) is str and _SID.fullmatch(sid) is not None
            and all(int(number) <= 0xFFFFFFFF for number in sid.split("-")[2:]))


def protected_sddl(sid: str) -> str:
    """Owner and primary group are the user. The DACL is protected and has one allow ACE.

    ``P`` stops inheritance. The ACE carries no inherit flags and no inherited
    flag, so a parent ACE cannot remain and this ACE is not itself inherited.
    The account is the SID text only, which blocks an SDDL breakout, and is
    never Everyone or Authenticated Users. The owner here is used when an
    object is created; a repair writes the DACL alone.
    """

    if not is_canonical_sid(sid) or _sid_key(sid) in _BANNED_ACCOUNTS:
        raise Win32Refused("sid_refused")
    return f"O:{sid}G:{sid}D:P(A;;FA;;;{sid})"


def is_device_name(name: str) -> bool:
    """Windows reserves a device stem even with spaces before an extension."""
    stem = str.partition(name, ".")[0]  # the stored text: a str subclass cannot answer for it
    return _DEVICE.fullmatch(str.upper(str.rstrip(stem, " "))) is not None


def normalize_windows_path(path: str) -> str:
    """Lexical absolute Windows path. Does not touch the filesystem and does not follow a link.

    ``..``, a relative path, a NUL, a trailing dot or space, and an alternate
    data stream are refused. ``.`` components are dropped. The drive letter is
    uppercased. A drive root stays ``C:\\``. Only an exact ``str`` is read: a
    subclass can answer one check with a text it does not hold.
    """

    if type(path) is not str or not path or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise Win32Refused("path_refused")
    extended = False
    body = path.replace("/", "\\")
    if body.startswith("\\\\?\\"):
        extended = True
        body = body[4:]
        if body.upper().startswith("UNC\\"):
            raise Win32Refused("path_refused")
    if body.startswith("\\\\"):
        raise Win32Refused("path_refused")
    if len(body) < 2 or body[1] != ":":
        raise Win32Refused("path_refused")
    drive = body[0]
    if drive not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz":
        raise Win32Refused("path_refused")
    rest = body[2:]
    if not rest.startswith("\\"):
        raise Win32Refused("path_refused")
    rest = rest[1:]
    parts: list[str] = []
    for part in rest.split("\\"):
        if part == "":
            continue
        if part == ".":
            continue
        if part == "..":
            raise Win32Refused("path_refused")
        if part.endswith(" ") or part.endswith("."):
            raise Win32Refused("path_refused")
        if any(ch in part for ch in '<>:"|?*'):
            raise Win32Refused("path_refused")
        if is_device_name(part):
            raise Win32Refused("path_refused")
        parts.append(part)
    built = drive.upper() + ":\\" + "\\".join(parts) if parts else drive.upper() + ":\\"
    if extended:
        return "\\\\?\\" + built
    return built


def chain(path: str) -> list[str]:
    """Prefixes from the drive root through ``path``. ``path`` is already normalized."""

    extended = path.startswith("\\\\?\\")
    body = path[4:] if extended else path
    drive_root = body[:3]
    prefix = "\\\\?\\" + drive_root if extended else drive_root
    out = [prefix]
    rest = body[3:]
    if not rest:
        return out
    acc = prefix
    for part in rest.split("\\"):
        acc = acc + part if acc.endswith("\\") else acc + "\\" + part
        out.append(acc)
    return out


def split_root(path: str) -> tuple[str, list[str]]:
    """``(drive root, names below it)`` of a normalized path: the root is opened by path, each name by handle."""

    extended = path.startswith("\\\\?\\")
    body = path[4:] if extended else path
    root = ("\\\\?\\" if extended else "") + body[:3]
    return root, [part for part in body[3:].split("\\") if part]


def _join(parent: str, name: str) -> str:
    if parent.endswith("\\"):
        return parent + name
    return parent + "\\" + name


def _sid_key(value: str | None) -> str:
    return (value or "").upper()


def _dacl_section(sddl: str) -> tuple[str, str] | None:
    start = sddl.find("D:")
    if start < 0:
        return None
    rest = sddl[start + 2:]
    flags: list[str] = []
    index = 0
    while index < len(rest) and rest[index] != "(":
        flags.append(rest[index])
        index += 1
    body = rest[index:]
    sacl = body.find("S:")
    if sacl >= 0:
        body = body[:sacl]
    return "".join(flags), body


def _protected(flags: str) -> bool:
    leftover = flags.replace("AI", "").replace("AR", "")
    return leftover == "P"


def _flag_codes(flags: str) -> set[str]:
    if len(flags) % 2:
        return {"BAD"}
    return {flags[index:index + 2] for index in range(0, len(flags), 2)}


def _full_access(rights: str) -> bool:
    """True for exactly ``FA`` or the number ``0x1f01ff`` (hex digits in any case); anything else is not."""

    if rights.upper() == FULL_ACCESS_CODE:
        return True
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", rights) is None:
        return False
    return int(rights, 16) == FULL_ACCESS_MASK


def user_only_dacl(sddl: str | None, sid: str) -> bool:
    """True when the DACL is protected and its only ACE allows ``sid`` full access on this object itself.

    The ACE must be an allow (``A``) for ``sid``, not inherited (``ID``), not
    inherit-only (``IO``, which grants nothing on this object), flagged with
    nothing but ``OI``, ``CI`` and ``NP``, and its rights must be exactly full
    access (``FA`` or ``0x1f01ff``). A read-only or any narrower ACE is not
    user-only in this sense and is repaired. Both object GUID fields must be
    empty: a plain allow ACE has neither.
    """

    if type(sddl) is not str or not is_canonical_sid(sid):
        return False
    section = _dacl_section(sddl)
    if section is None or not _protected(section[0]):
        return False
    if not _ACE.fullmatch(section[1]):
        return False
    parts = section[1][1:-1].split(";")
    if len(parts) != 6:
        return False
    ace_type, ace_flags, rights, object_guid, inherit_object_guid, account = parts
    if ace_type != "A" or object_guid != "" or inherit_object_guid != "":
        return False
    if not _flag_codes(ace_flags) <= _OWN_ACE_FLAGS:
        return False
    if not _full_access(rights):
        return False
    if _sid_key(account) in _BANNED_ACCOUNTS:
        return False
    return _sid_key(account) == _sid_key(sid)


def backend(api: object | None = None) -> object:
    """The caller-supplied fake, or the real Windows backend.

    On POSIX this refuses before importing ``_api``, so no Windows DLL is loaded.
    """

    if api is not None:
        return api
    if os.name != "nt":
        raise Win32Refused("platform_unsupported")
    from recursion_core.win32 import _api

    return _api.Api()


def check_owned(real: object, handle: object, sid: str, sddl: str, *, seen: Probe | None = None) -> None:
    """Hold an opened object to the user: not a reparse point, owned by ``sid``, and a user-only DACL.

    A DACL that is not user-only is replaced through ``handle`` (the DACL only,
    never the owner) and read back. ``owner_mismatch`` writes nothing.
    """

    _check_owned_checked(real, handle, sid, sddl, seen=seen)


def _check_owned_checked(real: object, handle: object, sid: str, sddl: str, *, seen: Probe | None = None) -> bool:
    if seen is None:
        seen = real.describe(handle)
    if seen.is_reparse:
        raise Win32Refused("reparse_point")
    if _sid_key(seen.owner) != _sid_key(sid):
        raise Win32Refused("owner_mismatch")
    if user_only_dacl(seen.dacl, sid):
        return False
    real.apply_handle(handle, sddl)
    seen = real.describe(handle)
    if seen.is_reparse:
        raise Win32Refused("reparse_point")
    if _sid_key(seen.owner) != _sid_key(sid):
        raise Win32Refused("owner_mismatch")
    if not user_only_dacl(seen.dacl, sid):
        raise Win32Refused("dacl_refused")
    return True


def _folder(real: object, handle: object) -> None:
    probe = getattr(real, "probe_attributes", None)
    seen = probe(handle) if callable(probe) else real.describe(handle)
    if seen.is_reparse:
        raise Win32Refused("reparse_point")
    if not seen.is_dir:
        raise Win32Refused("path_refused")


def open_state_dir_checked(api: object | None = None) -> tuple[str, object, str, bool]:
    """``(path, handle, owner_sid, repaired)`` of the user-only state directory, creating it when missing."""

    real = backend(api)
    sid = real.current_user_sid()
    sddl = protected_sddl(sid)
    raw_root = real.local_appdata()
    if not isinstance(raw_root, str) or raw_root == "":
        raise Win32Refused("localappdata_missing")
    state = _join(normalize_windows_path(raw_root), STATE_NAME)
    root, names = split_root(state)
    handle = real.open_root(root)
    try:
        _folder(real, handle)
        for name in names[:-1]:
            child = real.open_dir(handle, name)
            previous, handle = handle, child
            real.release_handle(previous)
            if handle is None:
                raise Win32Refused("localappdata_missing")
            _folder(real, handle)
        parent, handle = handle, None
        try:
            handle = real.open_dir(parent, names[-1])
            if handle is None:
                try:
                    handle = real.create_dir(parent, names[-1], sddl)
                except FileExistsError:
                    handle = real.open_dir(parent, names[-1])
                if handle is None:
                    raise Win32Refused("path_refused")
        finally:
            real.release_handle(parent)
        seen = real.describe(handle)
        if seen.is_reparse:
            raise Win32Refused("reparse_point")
        if not seen.is_dir:
            raise Win32Refused("path_refused")
        repaired = _check_owned_checked(real, handle, sid, sddl, seen=seen)
        held, handle = handle, None
        return state, held, sid, repaired
    finally:
        if handle is not None:
            real.release_handle(handle)


def open_state_dir(api: object | None = None) -> tuple[str, object]:
    """``(path, handle)`` of the user-only state directory, creating it when it is missing.

    The caller owns the handle and gives it back with ``release_handle``. Refuses
    ``localappdata_missing`` when a folder above the state directory is absent,
    ``reparse_point`` when any component is a reparse point, ``path_refused``
    when one is not a folder, ``owner_mismatch`` when the state directory's
    owner SID is not the current user (and does not rewrite it), and
    ``dacl_refused`` when a directory we own still does not read back as a
    protected user-only DACL after the write. Every handle opened here and not
    returned is released, on a refusal too.
    """

    state, held, _sid, _repaired = open_state_dir_checked(api)
    return state, held


def ensure_state_dir(api: object | None = None) -> str:
    """Return the user-only state directory, creating it when it is missing (``open_state_dir``, handle released)."""

    real = backend(api)
    state, handle = open_state_dir(real)
    real.release_handle(handle)
    return state
