#!/usr/bin/env python3
"""Offline structural verification, independent of DEFLATE encoder output.

Profile v1: regular files only, POSIX relative NFC paths sorted by UTF-8 bytes,
mode 0644, ZIP DOS timestamp 1980-01-01, TAR/GZIP timestamp zero. ZIP headers
must agree, with Unix creator, no extras/comments/encryption/descriptors/ZIP64.
TAR is canonical USTAR with zero ownership and record padding; GZIP is a single
member without optional headers. Unsupported layouts fail closed. Nothing is
extracted. Compressed input and expanded data have explicit resource limits.

Leaves encode u32be(path UTF-8 length) || path UTF-8 || u64be(size) || SHA256(data).
The tree uses RFC 9162 section 2.1.1 SHA-256 domain separation and split rule.
This leaf encoding is local profile v1, not a certificate-transparency format.
Compression bytes, sizes, level hints and GZIP OS tags do not enter the root.

verify_archive(path) fingerprints a structurally canonical archive. Supply an
independently trusted expected_root to detect content changes with recomputed
checksums. A root alone neither authenticates a publisher nor validates wheel
packaging metadata. This additive module does not replace existing release gates.

CLI: python tools/release/reproducible_verify.py FILE --expect-root HEX --audit
The audit self-check observes CPython events in an isolated child, including
module imports. It is a regression check, not an OS network sandbox or a proof
about native code that bypasses CPython auditing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tarfile
import unicodedata
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 100_000
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
_END = struct.Struct("<4s4H2IH")
_CENTRAL = struct.Struct("<4s6H3I5H2I")
_LOCAL = struct.Struct("<4s5H3I2H")


class VerificationError(ValueError):
    """Malformed, noncanonical, over-budget or content-mismatched artifact."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


@dataclass(frozen=True)
class Member:
    path: str
    size: int
    sha256: str

    def leaf_bytes(self) -> bytes:
        name = self.path.encode("utf-8")
        return struct.pack(">I", len(name)) + name + struct.pack(">Q", self.size) + bytes.fromhex(self.sha256)


@dataclass(frozen=True)
class Verification:
    root: str
    members: tuple[Member, ...]
    profile: str = "recursion-archive-v1"


def merkle_root(leaves: list[bytes]) -> str:
    """RFC 9162 tree hash; no duplicated last leaf for non-power-of-two trees."""
    def tree(start: int, count: int) -> bytes:
        if count == 0:
            return hashlib.sha256(b"").digest()
        if count == 1:
            return hashlib.sha256(b"\x00" + leaves[start]).digest()
        split = 1 << ((count - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + tree(start, split) + tree(start + split, count - split)).digest()

    return tree(0, len(leaves)).hex()


def _path(name: str) -> bytes:
    _require(bool(name) and not name.startswith("/"), "empty or absolute path")
    _require("\\" not in name and ":" not in name, "backslash or drive/stream path")
    _require(all(part not in ("", ".", "..") for part in name.split("/")), "noncanonical path component")
    _require(all(ord(c) >= 32 and ord(c) != 127 for c in name), "control character in path")
    _require(unicodedata.normalize("NFC", name) == name, "path is not NFC")
    # Refuse Windows extraction aliases as well, despite never extracting here.
    for part in name.split("/"):
        _require(not part.endswith((" ", ".")), "trailing dot or space in path")
        _require(not re.fullmatch(r"(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])", part.split(".")[0]),
                 "reserved device path")
    return name.encode("utf-8", "strict")


def _append(members: list[Member], seen: set[str], name: str, data: bytes) -> None:
    key = _path(name)
    _require(len(members) < MAX_MEMBERS, "member count limit exceeded")
    if members:
        _require(members[-1].path.encode("utf-8") < key, "duplicate or unsorted member")
    # A regular file cannot also be an implicit directory.
    parents = {"/".join(name.split("/")[:i]) for i in range(1, len(name.split("/")))}
    _require(not parents.intersection(seen), "file/directory path collision")
    members.append(Member(name, len(data), hashlib.sha256(data).hexdigest()))
    seen.add(name)


def _inflate(data: bytes, limit: int, wbits: int) -> bytes:
    inflater = zlib.decompressobj(wbits)
    plain = inflater.decompress(data, limit + 1)
    _require(len(plain) <= limit, "expanded data limit exceeded")
    _require(inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail,
             "truncated, concatenated or trailing compressed stream")
    return plain


def _zip(raw: bytes) -> list[Member]:
    _require(len(raw) >= _END.size, "truncated ZIP")
    sig, disk, cd_disk, disk_count, count, cd_size, cd_start, comment = _END.unpack(raw[-_END.size:])
    _require(sig == b"PK\x05\x06" and disk == cd_disk == comment == 0, "noncanonical ZIP end")
    _require(count == disk_count and count < 65535 and count <= MAX_MEMBERS, "ZIP count or ZIP64")
    _require(cd_start + cd_size == len(raw) - _END.size, "ZIP central directory bounds")
    cursor, offset, total = cd_start, 0, 0
    members: list[Member] = []
    seen: set[str] = set()
    for _ in range(count):
        _require(cursor + _CENTRAL.size <= len(raw) - _END.size, "truncated central header")
        fields = _CENTRAL.unpack_from(raw, cursor)
        (sig, made, needed, flags, method, time, date, crc, compressed, size,
         name_len, extra, note, disk, internal, external, local_offset) = fields
        _require(sig == b"PK\x01\x02" and made == 0x314 and needed == 20, "ZIP version or creator")
        _require(method in (0, 8) and flags in (0, 0x800), "ZIP compression or flags")
        _require(time == 0 and date == 33, "noncanonical ZIP timestamp")
        _require(external == (0o100644 << 16), "ZIP permissions or non-regular member")
        _require(extra == note == disk == internal == 0, "ZIP extra metadata")
        start = cursor + _CENTRAL.size
        cursor = start + name_len
        _require(cursor <= len(raw) - _END.size, "truncated ZIP name")
        name_bytes = raw[start:cursor]
        name = name_bytes.decode("utf-8" if flags else "ascii", "strict")
        _require(flags == (0x800 if not name.isascii() else 0), "noncanonical ZIP name encoding")
        _require(local_offset == offset and offset + _LOCAL.size <= cd_start, "ZIP local order or gap")
        local = _LOCAL.unpack_from(raw, offset)
        expected = (b"PK\x03\x04", needed, flags, method, time, date, crc, compressed, size, name_len, 0)
        _require(local == expected, "ZIP local/central header mismatch")
        start = offset + _LOCAL.size
        _require(raw[start:start + name_len] == name_bytes, "ZIP local/central name mismatch")
        start += name_len
        offset = start + compressed
        _require(offset <= cd_start, "ZIP member overlaps central directory")
        total += size
        _require(total <= MAX_EXPANDED_BYTES, "ZIP expanded data limit exceeded")
        payload = raw[start:offset]
        plain = _inflate(payload, size, -15) if method == 8 else payload
        _require(len(plain) == size and zlib.crc32(plain) == crc, "ZIP size or CRC mismatch")
        _append(members, seen, name, plain)
    _require(cursor == len(raw) - _END.size and offset == cd_start, "ZIP unaccounted bytes")
    return members


def _tar_gz(raw: bytes) -> list[Member]:
    _require(len(raw) >= 18 and raw[:8] == b"\x1f\x8b\x08\x00\x00\x00\x00\x00",
             "GZIP timestamp, flags or header")
    _require(raw[8] in (0, 2, 4) and raw[9] in (3, 255), "unsupported GZIP level hint or OS")
    plain = _inflate(raw, MAX_EXPANDED_BYTES, 31)  # Also checks trailer CRC and ISIZE.
    _require(len(plain) % tarfile.RECORDSIZE == 0, "TAR record padding")
    members: list[Member] = []
    seen: set[str] = set()
    offset = 0
    while offset + 512 <= len(plain) and any(plain[offset:offset + 512]):
        block = plain[offset:offset + 512]
        info = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
        _require(info.type == tarfile.REGTYPE and not info.linkname, "TAR non-regular member")
        _require(info.mode == 0o644, "TAR permissions")
        _require(info.mtime == 0 and info.uid == info.gid == 0 and not info.uname and not info.gname,
                 "TAR timestamp or ownership")
        _require(info.devmajor == info.devminor == 0, "TAR device metadata")
        _require(info.tobuf(tarfile.USTAR_FORMAT, "utf-8", "strict") == block, "noncanonical USTAR header")
        start = offset + 512
        end = start + info.size
        offset = end + (-info.size % 512)
        _require(info.size >= 0 and offset <= len(plain), "truncated TAR member")
        _require(not any(plain[end:offset]), "nonzero TAR member padding")
        _append(members, seen, info.name, plain[start:end])
    end_size = ((offset + 1024 + tarfile.RECORDSIZE - 1) // tarfile.RECORDSIZE) * tarfile.RECORDSIZE
    _require(len(plain) == end_size and not any(plain[offset:]), "TAR end markers or trailing data")
    return members


def verify_archive(path: str | Path, expected_root: str | None = None) -> Verification:
    """Validate structure and optionally a trusted content root, without extraction."""
    if expected_root is not None:
        _require(re.fullmatch(r"[0-9a-f]{64}", expected_root) is not None, "invalid expected root")
    path = Path(path)
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_ARCHIVE_BYTES + 1)
        _require(len(raw) <= MAX_ARCHIVE_BYTES, "archive size limit exceeded")
        if path.name.endswith((".whl", ".zip")):
            members = _zip(raw)
        elif path.name.endswith(".tar.gz"):
            members = _tar_gz(raw)
        else:
            raise VerificationError("expected .whl, .zip or .tar.gz")
        root = merkle_root([m.leaf_bytes() for m in members])
        _require(expected_root is None or root == expected_root, "uncompressed content root mismatch")
        return Verification(root, tuple(members))
    except (OSError, UnicodeError, struct.error, tarfile.TarError, zlib.error, OverflowError) as error:
        raise VerificationError(f"invalid archive: {error}") from error


# Install before importing the verifier, so even an import-time call is observed.
# Record before raising: an implementation that swallows the error still fails.
_AUDIT_CHILD = r'''
import sys
events = []
def guard(event, args):
    if event.startswith(("socket.", "urllib.", "http.client.")):
        events.append(event)
        raise RuntimeError("network audit event: " + event)
sys.addaudithook(guard)
import json
import runpy
try:
    module = runpy.run_path(sys.argv[1], run_name="reproducible_verify_audit")
    expected = sys.argv[3] or None
    result = module["verify_archive"](sys.argv[2], expected)
    if events:
        raise RuntimeError("network events were swallowed")
    print(json.dumps({"root": result.root, "network_events": events,
                      "gil_enabled": getattr(sys, "_is_gil_enabled", lambda: True)()}))
except Exception as error:
    print(json.dumps({"error": str(error), "network_events": events}))
    sys.exit(1)
'''


def audit_self_check(path: str | Path, expected_root: str | None = None) -> dict:
    """Verify in a fresh -I -S child and fail on any observed network audit event."""
    command = [sys.executable, "-I", "-S", "-B"]
    free_threaded = getattr(sys, "_is_gil_enabled", lambda: True)() is False
    if free_threaded:
        command += ["-X", "gil=0"]
    command += ["-c", _AUDIT_CHILD, str(Path(__file__).resolve()), str(Path(path).resolve()), expected_root or ""]
    try:
        child = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        _require(child.returncode == 0, "audit child failed: " + child.stdout.strip() + child.stderr.strip())
        receipt = json.loads(child.stdout)
        _require(receipt.get("network_events") == [], "audit observed network events")
        _require(not free_threaded or receipt.get("gil_enabled") is False, "audit child enabled GIL")
        return receipt
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
        raise VerificationError(f"audit self-check failed: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expect-root")
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = verify_archive(args.archive, args.expect_root)
        output = asdict(result)
        if args.audit:
            output["audit"] = audit_self_check(args.archive, result.root)
        print(json.dumps(output, sort_keys=True))
        return 0
    except VerificationError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
