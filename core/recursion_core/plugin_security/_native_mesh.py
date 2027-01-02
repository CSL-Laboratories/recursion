"""Value-only adapters for the optional mesh bindings.

Keep mesh imports lazy. Sketches are sequences of (count, key_xor, hash_xor)
rows. RSL rows follow RslEntry field order. Outputs use immutable tuples.
"""

from functools import wraps

OPS = {}
_FRAME = 1 << 20
PROOF_CAP = _FRAME + (_FRAME // 1024 - 1) * 64
_IBLT = "E_IBLT_DECODE_POISON"
_RSL = "E_RSL_FENCE_STALE"


def _reference(fn):
    @wraps(fn)
    def call(*args, **kwargs):
        from recursion_core.mesh import MeshError, two_store_sync
        from ._native_dispatch import NativeDispatchError

        # The ordinary mesh hash selector may itself dispatch to this wheel.
        token = two_store_sync._REFERENCE_ONLY.set(True)
        try:
            return fn(*args, **kwargs)
        except MeshError as exc:
            raise NativeDispatchError(exc.code, exc.detail) from exc
        finally:
            two_store_sync._REFERENCE_ONLY.reset(token)

    OPS[fn.__name__] = call
    return call


def _sequence(value, cap, code):
    from ._native_dispatch import _require

    _require(type(value) is list or type(value) is tuple, code)
    items = value[:cap + 1]
    _require(len(items) <= cap, code)
    return items


@_reference
def expected_outboard_bytes(payload_len):
    from recursion_core.mesh import two_store_sync as sync
    return sync.expected_outboard_bytes(payload_len)


@_reference
def check_outboard_ratio(payload_bytes, outboard_bytes):
    from recursion_core.mesh import two_store_sync as sync
    return sync.check_outboard_ratio(payload_bytes, outboard_bytes)


@_reference
def bao_create_outboard(data):
    from recursion_core.mesh import two_store_sync as sync
    from ._native_dispatch import _bytes
    return tuple(sync.bao_create_outboard(_bytes(data, _FRAME)))


@_reference
def bao_encode_range(payload, root, outboard, start, end):
    from recursion_core.mesh import two_store_sync as sync
    from ._native_dispatch import _bytes, _require
    data = _bytes(payload, _FRAME)
    _require(type(root) is bytes and len(root) == 32 and sync._u64(start, end), "E_BAO_CHUNK_VERIFY")
    board = _bytes(outboard, _FRAME, "E_BAO_OUTBOARD_RATIO")
    return sync.bao_encode_range(data, root, board, start, end)


@_reference
def bao_verify_range(root, total_len, encoded, start, end):
    from recursion_core.mesh import two_store_sync as sync
    from ._native_dispatch import _bytes, _require
    _require(type(root) is bytes and len(root) == 32, "E_BAO_CHUNK_VERIFY")
    _require(type(total_len) is int and 0 <= total_len <= _FRAME, "E_BAO_CHUNK_VERIFY")
    proof = _bytes(encoded, PROOF_CAP, "E_BAO_CHUNK_VERIFY")
    return sync.bao_verify_range(root, total_len, proof, start, end)


@_reference
def iblt_key_checksum(key):
    from recursion_core.mesh import two_store_sync as sync
    return sync.iblt_key_checksum(key)


@_reference
def iblt_encode(keys, symbol_count=24):
    from recursion_core.mesh import two_store_sync as sync
    sketch = sync.iblt_encode(_sequence(keys, sync.MAX_IBLT_SYMBOLS, _IBLT), symbol_count)
    return tuple((cell.count, cell.key_xor, cell.hash_xor) for cell in sketch.cells)


def _sketch(rows):
    from recursion_core.mesh import two_store_sync as sync
    from ._native_dispatch import _require
    cells = []
    for row in _sequence(rows, sync.MAX_IBLT_SYMBOLS, _IBLT):
        fields = _sequence(row, 3, _IBLT)
        _require(len(fields) == 3, _IBLT)
        cells.append(sync.IbltCell(*fields))
    return sync.IbltSketch(tuple(cells))


@_reference
def iblt_decode(local_sketch, peer_sketch):
    from recursion_core.mesh import two_store_sync as sync
    diff = sync.iblt_decode(_sketch(local_sketch), _sketch(peer_sketch))
    return diff.local_only, diff.peer_only


@_reference
def check_iblt_speedup(merkle_bytes, iblt_bytes):
    from recursion_core.mesh import two_store_sync as sync
    return sync.check_iblt_speedup(merkle_bytes, iblt_bytes)


@_reference
def merkle_root_keys(keys):
    from recursion_core.mesh import two_store_sync as sync
    return sync.merkle_root_keys(_sequence(keys, sync.MAX_IBLT_SYMBOLS, _IBLT))


@_reference
def merkle_walk_diff(local_keys, peer_keys):
    from recursion_core.mesh import two_store_sync as sync
    local = _sequence(local_keys, sync.MAX_IBLT_SYMBOLS, _IBLT)
    peer = _sequence(peer_keys, sync.MAX_IBLT_SYMBOLS, _IBLT)
    diff, a, b = sync.merkle_walk_diff(local, peer)
    return (diff.local_only, diff.peer_only), a, b


def _entry(row):
    from recursion_core.mesh.storm_rsl import RslEntry
    from ._native_dispatch import _require
    fields = _sequence(row, 5, _RSL)
    _require(len(fields) == 5, _RSL)
    return RslEntry(*fields)


@_reference
def rsl_entry_digest(entry):
    from recursion_core.mesh import storm_rsl
    from ._native_dispatch import NativeDispatchError
    try:
        return storm_rsl.rsl_entry_digest(_entry(entry))
    except ValueError as exc:
        raise NativeDispatchError(_RSL, str(exc)) from exc


@_reference
def rsl_fence_check(prev, nxt):
    from recursion_core.mesh import storm_rsl
    return storm_rsl.rsl_fence_check(_entry(prev), _entry(nxt))


@_reference
def rsl_verify_chain(entries):
    from recursion_core.mesh import storm_rsl
    return storm_rsl.verify_rsl_chain_offline([_entry(row) for row in _sequence(entries, _FRAME // 112, _RSL)])
