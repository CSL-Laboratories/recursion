"""Optional bounded native LZ4 dispatch for TBW1 turn frames (<= 1 MiB).

Pure stdlib (``os``) plus lazy ``_native_dispatch`` import; no network,
subprocess, file I/O, or dynamic code execution.
"""

from __future__ import annotations

import os

from recursion_core.events.turn_codec import (
    MAX_LENGTH,
    TurnFrameError,
    lz4_block_compress,
    lz4_block_decompress,
)

NATIVE_MAX_BYTES = 1 << 20
_DECOMPRESS_REFUSAL_CODES = frozenset(("E_LZ4_CORRUPT", "E_LZ4_LEN", "E_LZ4_RATIO"))
_OPTIONAL_DISPATCH_NAMES = frozenset((
    "recursion_core",
    "recursion_core.plugin_security",
    "recursion_core.plugin_security._native_dispatch",
))


def _dispatch_mode() -> str:
    norm = (os.environ.get("RECURSION_NATIVE") or "").strip()
    return norm if norm in ("0", "1") else "auto"


def _dispatch_module(strict: bool):
    try:
        from recursion_core.plugin_security import _native_dispatch as mod
    except ModuleNotFoundError as exc:
        if not strict and exc.name in _OPTIONAL_DISPATCH_NAMES:
            return None
        raise
    return mod


def compress_frame_lz4(data: bytes) -> bytes:
    """Compress a TBW1 LZ4 frame body via bounded native dispatch for 1..1 MiB inputs."""
    if type(data) is not bytes:
        with memoryview(data) as view:
            data = view.tobytes()
    size = len(data)
    mode = _dispatch_mode()
    if size == 0 or size > NATIVE_MAX_BYTES or mode == "0":
        return lz4_block_compress(data)
    nd = _dispatch_module(mode == "1")
    if nd is None:
        return lz4_block_compress(data)
    fn = nd.impl("lz4_compress_bounded")
    if fn is nd._compress:
        return lz4_block_compress(data)
    try:
        out = fn(data, max_out=NATIVE_MAX_BYTES)
    except Exception as exc:
        if getattr(exc, "code", None) == "E_LZ4_BOUND":
            return lz4_block_compress(data)
        raise
    if type(out) is not bytes or not out or len(out) > NATIVE_MAX_BYTES:
        raise nd.NativeDispatchError("E_LZ4_CORRUPT", "invalid native compressed block")
    return out


def decompress_frame_lz4(body: bytes, length: int) -> bytes:
    """Decompress a TBW1 LZ4 frame body via bounded native dispatch for <= 1 MiB blocks."""
    if type(length) is not int:
        raise TurnFrameError("lz4_size_mismatch")
    if length > MAX_LENGTH:
        raise TurnFrameError("frame_too_large")
    if type(body) is not bytes:
        with memoryview(body) as view:
            body = view.tobytes()
    mode = _dispatch_mode()
    if (
        not body
        or length < 0
        or length > NATIVE_MAX_BYTES
        or len(body) > NATIVE_MAX_BYTES
        or mode == "0"
    ):
        return lz4_block_decompress(body, length)
    nd = _dispatch_module(mode == "1")
    if nd is None:
        return lz4_block_decompress(body, length)
    fn = nd.impl("lz4_decompress_bounded")
    if fn is nd._decompress:
        return lz4_block_decompress(body, length)
    try:
        out = fn(body, expected_len=length, max_out=NATIVE_MAX_BYTES)
    except Exception as exc:
        code = getattr(exc, "code", None)
        if code == "E_LZ4_BOUND":
            return lz4_block_decompress(body, length)
        if code in _DECOMPRESS_REFUSAL_CODES:
            # Re-run the pure reference decoder on the refusal path to preserve exact
            # TurnFrameError.reason codes while failing shut if pure does not raise.
            lz4_block_decompress(body, length)
            raise TurnFrameError("lz4_size_mismatch" if code == "E_LZ4_LEN" else "lz4_corrupt") from exc
        raise
    if type(out) is not bytes or len(out) != length:
        raise TurnFrameError("lz4_size_mismatch")
    return out
