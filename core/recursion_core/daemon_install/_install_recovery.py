"""Rollback file-removal and read-only SQLite store validation helpers for daemon_install."""

from __future__ import annotations

import contextlib
import os
import secrets
import sqlite3

from .errors import InstallRefused


def remove_entry(fd: int, name: str, mine: tuple[int, int] | None, *, os_mod=os) -> None:
    """Remove ``name`` in the opened folder ``fd`` while it is ``mine`` (or before identity was read)."""

    with contextlib.suppress(OSError):
        if mine is None:
            os_mod.unlink(name, dir_fd=fd)
        else:
            info = os_mod.stat(name, dir_fd=fd, follow_symlinks=False)
            if (info.st_dev, info.st_ino) == mine:
                os_mod.unlink(name, dir_fd=fd)


def take_away(fd: int, name: str, mine: tuple[int, int], *, os_mod=os, secrets_mod=secrets) -> tuple[str, str]:
    """Rename before comparing identity. Report a displaced replacement separately from our own leftovers."""

    aside = f".{name}.{secrets_mod.token_hex(8)}.gone"
    try:
        os_mod.rename(name, aside, src_dir_fd=fd, dst_dir_fd=fd)
    except FileNotFoundError:
        return "gone", ""
    except OSError:
        return "left", name
    try:
        info = os_mod.stat(aside, dir_fd=fd, follow_symlinks=False)
    except OSError:
        return "left", aside
    if (info.st_dev, info.st_ino) == mine:
        try:
            os_mod.unlink(aside, dir_fd=fd)
        except FileNotFoundError:
            return "gone", ""
        except OSError:
            return "left", aside
        return "removed", ""
    try:  # another program's file: back at its name, never over one put there since
        os_mod.link(aside, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os_mod.unlink(aside, dir_fd=fd)
    except OSError:
        try:
            os_mod.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            try:
                os_mod.rename(aside, name, src_dir_fd=fd, dst_dir_fd=fd)
            except OSError:
                return "unrestored", aside
        except OSError:
            return "unrestored", aside
        else:  # A new entry occupies the original name.
            return "unrestored", aside
    return "other", ""


def ledger_still_at(fd: int, name: str, mine: tuple[int, int], *, os_mod=os) -> bool:
    """Return True when ``name`` in ``fd`` still matches ``mine`` or cannot be verified safely."""

    try:
        cur = os_mod.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return (cur.st_dev, cur.st_ino) == mine


def open_store(path: str, magic: str, *, check_only: bool = False, sqlite3_mod=sqlite3) -> str | None:
    """Probe existing application tables without running migrations. Return the ledger anchor if present."""

    from recursion_core.plugin_security import Refused, stores

    try:
        if check_only:
            stores.check_store(path, magic)
            return None
        tables = {
            stores.BREAKER_MAGIC: {"runs": "run_id connection plugin_id provider model_version",
                                   "faulted": "run_id", "tripped": "connection event_type"},
            stores.REVOCATION_MAGIC: {"revoked": "key_id generation"},
            stores.LEDGER_MAGIC: {"profiles": "profile_id digest", "charges": "idempotency_key profile_id amount_minor"},
        }[magic]
        with contextlib.closing(stores.open_store(path, magic)) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise sqlite3_mod.DatabaseError("quick_check failed")
            names = db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND rootpage>0")
            if not tables.keys() <= {row[0] for row in names}:
                raise sqlite3_mod.DatabaseError("missing application table")
            for table, fields in tables.items():
                # Touch the table b-tree even when a covering index is intact.
                probe = db.execute(f"SELECT * FROM {table} NOT INDEXED LIMIT 1")
                probe.fetchone()
                columns = {col[0] for col in probe.description}
                if table == "revoked" and columns == {"key_id"}:  # before generation was added
                    continue
                if not columns.issuperset(fields.split()):
                    raise sqlite3_mod.DatabaseError(f"invalid columns in {table}")
            if magic == stores.LEDGER_MAGIC:
                row = db.execute("SELECT v FROM meta WHERE k='anchor'").fetchone()
                return None if row is None else row[0]
    except Refused as refusal:
        raise InstallRefused(refusal.code, f"{path}: {refusal.detail}") from None
    except sqlite3_mod.Error as exc:
        raise InstallRefused(f"{stores.KINDS[magic]}_invalid", f"{path}: {exc}") from None
    except OSError as exc:
        raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None
    return None
