"""Operator developer-key revocation CLI (IR-1; fail-closed against revoked.sqlite3).

Operates directly on the durable WAL FULL revocation store (``stores.REVOCATION_MAGIC``) with zero
network I/O and zero direct ``cryptography`` imports. Union-only monotone policy: ``unrevoke-audit``
never deletes or lowers a stored revocation row; it emits a deterministic re-grant audit packet citing
the exact stored generation for explicit operator re-granting (PRODUCT.md 4.4).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

from .canonical import canonical
from .errors import Refused
from .manifest import TrustStore, _KEY_ID
from .signing import key_id
from .stores import REVOCATION_MAGIC, open_store

__all__ = ["EXIT_OK", "EXIT_REFUSED", "EXIT_USAGE", "check_key", "list_revoked", "main", "revoke_key", "unrevoke_audit"]

EXIT_OK, EXIT_REFUSED, EXIT_USAGE = 0, 1, 2


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _UsageError(message)


def _resolve_kid(kid: str | None, public_key: str | None) -> str:
    if bool(kid) == bool(public_key):
        raise Refused("invalid_key_id", "supply exactly one of key_id or --public-key")
    resolved = key_id(public_key) if public_key is not None else kid
    if type(resolved) is not str or not _KEY_ID.fullmatch(resolved):
        raise Refused("invalid_key_id", "key id must match ed25519:<32 lowercase hex>")
    return resolved


def _abs_store(store: str) -> str:
    if type(store) is not str or not store or not os.path.isabs(store):
        raise Refused("revocation_store_untrusted", "store path must be an absolute path")
    return store


def revoke_key(store: str, *, kid: str | None = None, public_key: str | None = None) -> dict:
    """Atomically revoke a developer key in ``revoked.sqlite3`` (WAL FULL, fail-closed)."""
    path = _abs_store(store)
    target = _resolve_kid(kid, public_key)
    db = open_store(path, REVOCATION_MAGIC)
    try:
        mode = db.execute("PRAGMA journal_mode=WAL").fetchone()
        if mode is None or str(mode[0]).lower() != "wal":
            raise Refused("revocation_not_durable", "store could not enter WAL mode")
        db.execute("PRAGMA synchronous=FULL")
    finally:
        db.close()
    trust = TrustStore({}, revocation_store=path)
    try:
        generation = trust.revoke(target)
    finally:
        trust.close()
    verify_ro = TrustStore({}, revocation_store=path, read_only=True)
    stored_gen = verify_ro.generation(target)
    if stored_gen is None or stored_gen < generation:
        raise Refused("revocation_not_durable", target)
    return {
        "action": "revoke",
        "generation": stored_gen,
        "key_id": target,
        "revoked": True,
        "store": path,
    }


def list_revoked(store: str) -> dict:
    """Read-only snapshot of every revoked developer key and generation."""
    path = _abs_store(store)
    trust = TrustStore({}, revocation_store=path, read_only=True)
    entries = [
        {"generation": trust.generation(kid), "key_id": kid}
        for kid in sorted(trust.revoked)
    ]
    return {
        "action": "list",
        "count": len(entries),
        "revoked": entries,
        "store": path,
    }


def check_key(store: str, *, kid: str | None = None, public_key: str | None = None) -> dict:
    """Read-only check whether ``kid`` is currently revoked."""
    path = _abs_store(store)
    target = _resolve_kid(kid, public_key)
    trust = TrustStore({}, revocation_store=path, read_only=True)
    gen = trust.generation(target)
    return {
        "action": "check",
        "generation": gen,
        "key_id": target,
        "revoked": gen is not None,
        "store": path,
    }


def unrevoke_audit(store: str, *, kid: str | None = None, public_key: str | None = None,
                   reason: str, operator_ack: bool) -> dict:
    """Emit an auditable re-grant instruction without ever removing or lowering a revocation row."""
    path = _abs_store(store)
    target = _resolve_kid(kid, public_key)
    if operator_ack is not True:
        raise Refused("operator_ack_required", "pass --operator-ack to produce an unrevoke audit packet")
    if type(reason) is not str or not reason.strip() or len(reason) > 512:
        raise Refused("invalid_audit_reason", "reason must be 1 to 512 non-empty characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in reason):
        raise Refused("invalid_audit_reason", "reason must not contain control characters")
    trust = TrustStore({}, revocation_store=path, read_only=True)
    gen = trust.generation(target)
    if gen is None:
        raise Refused("key_not_revoked", target)
    body = {
        "action": "unrevoke_audit",
        "key_id": target,
        "order_after_revocation_generation": gen,
        "order_after_revoked_key": target,
        "reason": reason.strip(),
        "revocation_remains_active": True,
        "store_unchanged": True,
    }
    digest = hashlib.sha256(canonical(body)).hexdigest()
    body["audit_sha256"] = digest
    return body


def _build_parser() -> _Parser:
    parser = _Parser(prog="recursion-revoke", description="Operator developer-key revocation CLI (IR-1)")
    sub = parser.add_subparsers(dest="command", metavar="command")

    p_rev = sub.add_parser("revoke", help="durably revoke a developer key in revoked.sqlite3")
    p_rev.add_argument("--store", required=True, help="absolute path to revoked.sqlite3")
    p_rev.add_argument("key_id", nargs="?", default=None, help="ed25519:<32 lowercase hex>")
    p_rev.add_argument("--public-key", dest="public_key", default=None, help="64 lowercase hex public key")

    p_list = sub.add_parser("list", help="list all revoked developer keys (read-only snapshot)")
    p_list.add_argument("--store", required=True, help="absolute path to revoked.sqlite3")

    p_chk = sub.add_parser("check", help="check whether a developer key is revoked (read-only snapshot)")
    p_chk.add_argument("--store", required=True, help="absolute path to revoked.sqlite3")
    p_chk.add_argument("key_id", nargs="?", default=None, help="ed25519:<32 lowercase hex>")
    p_chk.add_argument("--public-key", dest="public_key", default=None, help="64 lowercase hex public key")

    p_un = sub.add_parser("unrevoke-audit", help="emit an auditable re-grant packet without modifying the store")
    p_un.add_argument("--store", required=True, help="absolute path to revoked.sqlite3")
    p_un.add_argument("key_id", nargs="?", default=None, help="ed25519:<32 lowercase hex>")
    p_un.add_argument("--public-key", dest="public_key", default=None, help="64 lowercase hex public key")
    p_un.add_argument("--reason", required=True, help="operator justification recorded in the audit packet")
    p_un.add_argument("--operator-ack", dest="operator_ack", action="store_true",
                      help="acknowledge that revoked.sqlite3 remains unchanged and re-grant is explicit")
    return parser


def main(argv: list[str] | None = None, *, out=None, err=None) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        print(f"usage error: {exc}", file=err)
        return EXIT_USAGE
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    if args.command is None:
        print("usage error: a command is required", file=err)
        return EXIT_USAGE
    try:
        if args.command == "revoke":
            result = revoke_key(args.store, kid=args.key_id, public_key=args.public_key)
        elif args.command == "list":
            result = list_revoked(args.store)
        elif args.command == "check":
            result = check_key(args.store, kid=args.key_id, public_key=args.public_key)
        elif args.command == "unrevoke-audit":
            result = unrevoke_audit(args.store, kid=args.key_id, public_key=args.public_key,
                                    reason=args.reason, operator_ack=bool(args.operator_ack))
        else:
            print(f"usage error: unknown command {args.command}", file=err)
            return EXIT_USAGE
    except Refused as exc:
        print(json.dumps({"code": exc.code, "detail": exc.detail}, sort_keys=True), file=out)
        return EXIT_REFUSED
    print(json.dumps(result, sort_keys=True), file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
