"""Optional TBW1 acceleration. Keep the events-only distribution usable on its own."""

from __future__ import annotations

import os
import threading

_recent = threading.local()


def _backend():
    mode = (os.environ.get("RECURSION_NATIVE") or "").strip()
    if mode == "0":
        return None, None
    try:
        from recursion_core.plugin_security import _native_dispatch as nd
    except ModuleNotFoundError as exc:
        if mode != "1" and exc.name in ("recursion_core.plugin_security",
                                        "recursion_core.plugin_security._native_dispatch"):
            return None, None
        raise
    try:
        return nd, nd._select()
    except nd.NativeDispatchError as exc:
        if exc.code == nd.E_NATIVE_UNAVAILABLE:
            raise nd.NativeDispatchError("E_NATIVE_REQUIRED", "TBW1") from exc
        raise


def take_digest(frame: bytes) -> bytes | None:
    """Pass the fused result to the writer's next frame_digest call by identity."""
    result = getattr(_recent, "encoded", None)
    if result is not None:
        del _recent.encoded
        if result[0] is frame:
            return result[1]
    return None


def encode_lz4_frame(data: bytes, prev_digest: bytes) -> tuple[bytes, bytes] | None:
    nd, mod = _backend()
    if mod is None or not nd._has_static(mod, "tbw1_encode_lz4_frame"):
        return None
    try:
        result = nd.impl("tbw1_encode_lz4_frame")(data, prev_digest)
    except Exception as exc:
        # Incompressible blocks can exceed the wheel's output cap.
        if getattr(exc, "code", None) == "E_LZ4_BOUND":
            return None
        raise
    if (type(result) is not tuple or len(result) != 2 or type(result[0]) is not bytes
            or not 45 < len(result[0]) <= 45 + nd._FRAME or result[0][:5] != b"TBW1\x02"
            or result[0][13:45] != prev_digest or int.from_bytes(result[0][5:9], "little") != len(data)
            or type(result[1]) is not bytes or len(result[1]) != 32):
        raise nd.NativeDispatchError("E_NATIVE_INVALID_RESULT", "tbw1_encode_lz4_frame")
    _recent.encoded = result
    return result


def verify_lz4_chain_batch(frames, digests, genesis_prev) -> list[tuple[int, str, bytes]] | None:
    nd, mod = _backend()
    if mod is None or not nd._has_static(mod, "tbw1_verify_lz4_chain_batch"):
        return None
    return nd.impl("tbw1_verify_lz4_chain_batch")(frames, digests, genesis_prev)
