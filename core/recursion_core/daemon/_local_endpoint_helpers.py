"""Win32 endpoint checks shared by the handle walk, descriptor reader, cleanup and lock."""

from __future__ import annotations


def directory_refusal(seen) -> str | None:
    if seen.is_reparse:
        return "reparse_point"
    if not seen.is_dir:
        return "not_a_directory"
    return None


def file_refusal(real, handle, seen, allowed_owners, *, lock: bool = False) -> str | None:
    if seen.is_reparse:
        return "reparse_point"
    if seen.is_dir:
        return "lock_is_directory" if lock else "endpoint_not_a_file"
    if (seen.owner or "").upper() not in allowed_owners:
        return "owner_mismatch"
    if real.links(handle) != 1:
        return "lock_hard_linked" if lock else "hard_linked"
    if not real.local_volume(handle):
        return "volume_not_local"
    return None


def open_for_read(wapi, directory, leaf: str):
    return wapi._nt_open(
        directory, leaf,
        wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
        wapi.FILE_OPEN,
        wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
        share=wapi.FILE_SHARE_ALL,
    )
