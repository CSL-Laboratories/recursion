"""Offline verifier of a scorecard bundle. It reads bytes and parses JSON and CSV text; it never imports,
executes or extracts anything from the input ZIP.

In order, each step refusing with a ``VerifyError`` reason code:

1. the archive: exactly the expected entry names, in sorted order, once each, stored, within size limits;
2. the manifest: strict keys, ``final`` true, signed, and the signature valid under the given key
   (an unsigned final manifest is refused, never treated as a draft);
3. ``SHA256SUMS``: strict lines, every summed entry's digest, and the manifest's digest of the file;
4. the plan: its own signature, the strict schema, and the audit of the receipts against it;
5. the Merkle root over the receipts against ``merkle.json`` and the manifest;
6. the replay: every table rebuilt from the plan and the receipts and compared byte for byte, so a table
   cell edited with SHA256SUMS rebuilt and the manifest re-signed is still refused.

Run: ``python -m eval.scorecard.verify_bundle BUNDLE.zip --fixture-key`` (the offline example key) or
``--key-file PATH``.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import io
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path

from eval.competition import receipt as receipt_mod
from eval.scorecard import bundle, register

MAX_BUNDLE_BYTES = 64 << 20
MAX_ENTRY_BYTES = 32 << 20
_PATH_OPEN = Path.open
_NOFOLLOW_ERRNOS = tuple(
    getattr(errno, name) for name in ("ELOOP", "EISDIR", "EMLINK", "EFTYPE") if hasattr(errno, name)
)
MANIFEST_KEYS = ("schema", "final", "entries", "sha256sums_sha256", "merkle_root", "leaf_count", "plan_sha256",
                 "competition_frozen_sha256", "disclaimer", "signature")
_SUM_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)")


class VerifyError(ValueError):
    """The bundle does not verify; the message is the reason code."""


def _read_entries(data: bytes) -> dict:
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_BUNDLE_BYTES:
        raise VerifyError("bundle_size")
    try:
        archive = zipfile.ZipFile(io.BytesIO(bytes(data)))
    except zipfile.BadZipFile:
        raise VerifyError("bundle_not_zip") from None
    with archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if names != list(bundle.ENTRIES):
            raise VerifyError("bundle_entries")
        entries = {}
        for info in infos:
            if (info.is_dir() or info.compress_type != zipfile.ZIP_STORED or info.flag_bits
                    or info.compress_size != info.file_size or info.file_size > MAX_ENTRY_BYTES):
                raise VerifyError("bundle_entry_kind")
            entries[info.filename] = archive.read(info)
    # The stored encoding is deterministic, including the local headers and end record.
    if data != bundle.zip_bytes(entries):
        raise VerifyError("bundle_not_canonical")
    return entries


def _json(data: bytes, code: str):
    try:
        value = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise VerifyError(code) from None
    if receipt_mod.canonical_json(value) + b"\n" != data:
        raise VerifyError(code + "_not_canonical")
    return value


def check_manifest_signature(manifest: dict, key: bytes, key_id=register.EXAMPLE_KEY_ID) -> None:
    if manifest.get("signature") is None:
        raise VerifyError("manifest_unsigned")
    if not register.signature_ok(manifest, key, key_id):
        raise VerifyError("manifest_signature_invalid")


def _check_manifest(manifest, key: bytes, key_id) -> dict:
    if not isinstance(manifest, dict):
        raise VerifyError("manifest_keys")
    if manifest.get("final") is not True:
        raise VerifyError("manifest_not_final")
    check_manifest_signature(manifest, key, key_id)
    body = sorted(name for name in manifest if name != "signature")
    if body != sorted(MANIFEST_KEYS[:-1]) or manifest["schema"] != bundle.MANIFEST_SCHEMA:
        raise VerifyError("manifest_keys")
    if manifest["entries"] != list(bundle.ENTRIES):
        raise VerifyError("manifest_entries")
    if manifest["competition_frozen_sha256"] != bundle.frozen_digest():
        raise VerifyError("competition_frozen_digest")
    if manifest["disclaimer"] != "offline conformance fixture; no public benchmark score is claimed":
        raise VerifyError("disclaimer")
    return manifest


def _check_sums(entries: dict, manifest: dict) -> None:
    text = entries["SHA256SUMS"]
    if hashlib.sha256(text).hexdigest() != manifest["sha256sums_sha256"]:
        raise VerifyError("sha256sums_digest")
    try:
        lines = text.decode("ascii").split("\n")
    except UnicodeDecodeError:
        raise VerifyError("sha256sums_format") from None
    if lines[-1] != "":
        raise VerifyError("sha256sums_format")
    listed = {}
    for line in lines[:-1]:
        match = _SUM_LINE.fullmatch(line)
        if match is None or match[2] in listed:
            raise VerifyError("sha256sums_format")
        listed[match[2]] = match[1]
    if sorted(listed) != sorted(bundle.SUMMED):
        raise VerifyError("sha256sums_names")
    for name, digest in sorted(listed.items()):
        if hashlib.sha256(entries[name]).hexdigest() != digest:
            raise VerifyError(f"sha256sums_mismatch:{name}")
    if hashlib.sha256(entries["plan.json"]).hexdigest() != manifest["plan_sha256"]:
        raise VerifyError("plan_digest")


def _receipts(data: bytes) -> list:
    if data and not data.endswith(b"\n"):
        raise VerifyError("receipts_format")
    out = []
    for line in data.split(b"\n")[:-1]:
        out.append(_json(line + b"\n", "receipts_format"))
    return out


def verify(data: bytes, key: bytes, key_id=register.EXAMPLE_KEY_ID) -> dict:
    try:
        return _verify(data, key, key_id)
    except VerifyError:
        raise
    except (ValueError, TypeError, KeyError, UnicodeError, OSError, EOFError, RuntimeError,
            OverflowError, RecursionError, zipfile.BadZipFile) as err:
        raise VerifyError("malformed_bundle") from err


def _verify(data: bytes, key: bytes, key_id) -> dict:
    """The verification report of a bundle; VerifyError with the reason code when any step fails."""
    if not register._valid_key(key):
        raise VerifyError("key_empty")
    entries = _read_entries(data)
    manifest = _check_manifest(_json(entries["manifest.json"], "manifest_json"), key, key_id)
    _check_sums(entries, manifest)
    plan = _json(entries["plan.json"], "plan_json")
    if not isinstance(plan, dict) or not register.signature_ok(plan, key, key_id):
        raise VerifyError("plan_signature")
    receipts = _receipts(entries["receipts.jsonl"])
    try:
        register.audit(plan, receipts)
    except (register.PlanError, register.AuditError) as err:
        raise VerifyError(f"audit:{err}") from None
    root = receipt_mod.merkle_root(receipts)
    merkle = _json(entries["merkle.json"], "merkle_json")
    if merkle != {"leaf_count": len(receipts), "root": root} or type(merkle["leaf_count"]) is not int:
        raise VerifyError("merkle_root")
    if (manifest["merkle_root"] != root or type(manifest["leaf_count"]) is not int
            or manifest["leaf_count"] != len(receipts)):
        raise VerifyError("manifest_merkle_root")
    try:
        replayed = bundle.build_tables(plan, receipts)
    except (KeyError, ValueError, TypeError):
        raise VerifyError("replay_failed") from None
    for name in bundle.TABLES:
        if entries[name] != replayed[name]:
            raise VerifyError(f"replay_mismatch:{name}")
    if entries["NOTICE.txt"] != bundle.NOTICE.encode("ascii"):
        raise VerifyError("notice")
    return {"ok": True, "merkle_root": root, "receipts": len(receipts), "plan_id": plan["plan_id"],
            "competition_frozen_sha256": manifest["competition_frozen_sha256"]}


def _read_regular_win32(path: Path, limit: int, kind: str) -> bytes:
    import ctypes
    import msvcrt
    from ctypes import wintypes
    from eval.competition.safeio import _windows_api, identity, plain

    create, release = _windows_api()
    before = os.lstat(path)
    if not plain(before) or not stat.S_ISREG(before.st_mode):
        raise VerifyError(kind + "_not_regular")
    handle = create(os.fspath(path), 0x80000000, 3, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDONLY)
    except BaseException:
        release(handle)
        raise
    try:
        after = os.lstat(path)
        opened = os.fstat(fd)
        if (not plain(after) or not stat.S_ISREG(opened.st_mode)
                or not identity(before, opened) or not identity(after, opened)):
            raise VerifyError(kind + "_not_regular")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise VerifyError(kind + "_size")
    return data


def _read_file(path: Path, limit: int, kind: str) -> bytes:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise VerifyError(kind + "_not_regular")
    if Path.open is not _PATH_OPEN:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise VerifyError(kind + "_size")
        return data
    if os.name == "nt":
        return _read_regular_win32(path, limit, kind)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as err:
        if err.errno in _NOFOLLOW_ERRNOS:
            raise VerifyError(kind + "_not_regular") from None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise VerifyError(kind + "_not_regular")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise VerifyError(kind + "_size")
    return data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.scorecard.verify_bundle",
                                     description="Verify a scorecard bundle offline.")
    parser.add_argument("bundle")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--key-file")
    group.add_argument("--fixture-key", action="store_true", help="the offline example key (fixtures only)")
    parser.add_argument("--key-id", default=register.EXAMPLE_KEY_ID)
    args = parser.parse_args(argv)
    try:
        key = (register.EXAMPLE_FIXTURE_KEY if args.fixture_key
               else _read_file(Path(args.key_file), MAX_ENTRY_BYTES, "key"))
        if not register._valid_key(key):
            raise VerifyError("key_empty")
        data = _read_file(Path(args.bundle), MAX_BUNDLE_BYTES, "bundle")
        report = verify(data, key, args.key_id)
    except (VerifyError, OSError) as err:
        print(f"REFUSED {err}")
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
