"""Bounded reference operations and input snapshots for native dispatch.

Resolve shared helpers through dispatch at call time so replacements there
also apply to composed operations, batches and shadow comparisons.
"""

from __future__ import annotations

from contextlib import nullcontext

from .. import plugin_security
from .canonical import CANONICAL_PROFILE_JCS as RFC

_FRAME = 1 << 20


def _dispatch():
    # Avoid an import per node while walking a tree. Support importing this
    # module first without a circular dependency at initialization.
    try:
        return plugin_security._native_dispatch
    except AttributeError:
        from . import _native_dispatch
        return _native_dispatch


def _limit(value):
    # PyO3 accepts int instances (including bool), not arbitrary __index__.
    if not isinstance(value, int):
        raise TypeError("expected an int")
    return max(-1, min(int.__index__(value), (1 << 63) - 1))


def _i64(value):
    nd = _dispatch()
    if not -(1 << 63) <= (val := nd.operator.index(value)) < (1 << 63):
        raise OverflowError("int too big to convert")
    return val


def _buffer_view(nd, value):
    # A caller-owned memoryview is already an export. Creating and releasing
    # nested views concurrently can invalidate the shared export on 3.14t.
    if type(value) is memoryview:
        return nullcontext(value)
    return getattr(nd, "memoryview", memoryview)(value)


def _bytes(value, cap=_FRAME + 64, err="E_ALLOC_BOUND"):
    nd = _dispatch()
    with _buffer_view(nd, value) as buf:
        if not buf.c_contiguous:
            raise BufferError("contiguous input required")
        nd._require(buf.nbytes <= cap, err)
        return bytes(buf)


def _profile(value):
    nd = _dispatch()
    # PyO3 extracts the string contents without invoking subclass equality.
    nd._require(isinstance(value, str), "E_JCS_PROFILE")
    profile = str.__str__(value)
    nd._require(profile in (nd.RFC, nd.V0), "E_JCS_PROFILE")
    return profile


_CBOR = object()
_MAX_CANONICAL = 262144


class _Budget:
    """Bound expanded graphs before materializing their encoded output."""

    def __init__(self, cbor):
        nd = _dispatch()
        self.code = "E_CBOR_SIZE" if cbor else "E_JCS_SIZE"
        self.nodes = self.chars = nd._MAX_CANONICAL

    def charge(self, cost):
        nd = _dispatch()
        self.nodes -= cost
        nd._require(self.nodes >= 0, self.code)

    def text(self, value):
        self.charge(len(value) // 256)
        # Keep validating siblings after output overflow, like the Rust writer.
        self.chars -= len(value)


def _text(value, profile, budget=None, *, key=False):
    nd = _dispatch()
    cbor = profile is nd._CBOR
    nd._require(type(value) is str, "E_CBOR_KEY" if cbor else "E_JCS_ID_NOT_STRING")
    if budget is not None:
        budget.text(value)
    if not value.isascii() and nd.re.search(r"[\ud800-\udfff]", value):
        raise nd.NativeDispatchError(("E_CBOR_KEY" if key else "E_CBOR_SYNTAX") if cbor else "E_JCS_LONE_SURROGATE")
    nd._require(profile != nd.V0 or value.isascii(), "E_JCS_NON_ASCII")
    return value


def _checked(value, profile, left, budget=None):
    nd = _dispatch()
    cbor = profile is nd._CBOR
    nd._require(left >= 0, "E_CBOR_DEPTH" if cbor else "E_JCS_DEPTH")
    if budget is not None:
        budget.charge(1)
    kind = type(value)
    if value is None or kind is bool:
        return value
    if kind is str:
        return nd._text(value, profile, budget)
    if kind is int:
        nd._require(abs(value) <= nd.MAX_INT, "E_CBOR_INT_RANGE" if cbor else "E_JCS_INT_RANGE")
        return value
    if kind is float:
        nd._require(not cbor, "E_CBOR_FLOAT")
        nd._require(profile != nd.V0, "E_JCS_FLOAT")
        nd._require(nd.math.isfinite(value), "E_JCS_NONFINITE")
        return int(value) if value.is_integer() and abs(value) <= nd.MAX_INT else value
    if kind is list or kind is tuple:
        items = value[:budget.nodes + 1] if budget is not None and kind is list else value
        return [nd._checked(item, profile, left - 1, budget) for item in items]
    if kind is dict:
        result = {}
        key_bytes = 0
        for k, v in value.copy().items():
            if budget is not None:
                budget.charge(1)
            name = nd._text(k, profile, budget, key=True)
            if budget is not None and not cbor and len(name) <= nd._MAX_CANONICAL:
                key_bytes += len(name.encode("utf-8"))
            result[name] = nd._checked(v, profile, left - 1, budget)
        if budget is not None and not cbor:
            n = len(result)
            budget.charge((n + key_bytes // 16) * n.bit_length() // 4)
        return result
    raise nd.NativeDispatchError("E_CBOR_SYNTAX" if cbor else "E_JCS_SYNTAX")


def _bounded_value(obj, profile, depth):
    nd = _dispatch()
    budget = nd._Budget(profile is nd._CBOR)
    value = nd._checked(obj, profile, depth, budget)
    nd._require(budget.chars >= 0, budget.code)
    return value


def _canonicalize(obj, *, profile=RFC):
    from recursion_core.approvals.effects import text_of

    nd = _dispatch()
    profile = nd._profile(profile)
    checked = nd._bounded_value(obj, profile, 32 if profile == nd.V0 else 64)
    result = nd._canonical_py(checked) if profile == nd.V0 else text_of(checked).encode("utf-8")
    nd._require(len(result) <= nd._MAX_CANONICAL, "E_JCS_SIZE")
    return result


def _cbor_header(major, n):
    if n < 24:
        return bytes([major | n])
    width = 1 if n <= 255 else 2 if n <= 65535 else 4 if n <= 0xffffffff else 8
    return bytes([major | (23 + width.bit_length())]) + n.to_bytes(width, "big")


def _cbor_text(text):
    nd = _dispatch()
    utf8 = text.encode("utf-8")
    return nd._cbor_header(0x60, len(utf8)) + utf8


def _cbor_canonicalize(obj):
    """RFC 8949 deterministic encoding of the wheel's restricted value tree."""
    nd = _dispatch()
    out = bytearray()

    def write(value):
        if value is None:
            out.append(0xf6)
        elif type(value) is bool:
            out.append(0xf5 if value else 0xf4)
        elif type(value) is int:
            out.extend(nd._cbor_header(0, value) if value >= 0 else nd._cbor_header(0x20, -1 - value))
        elif type(value) is str:
            out.extend(nd._cbor_text(value))
        elif type(value) is list:
            out.extend(nd._cbor_header(0x80, len(value)))
            for child in value:
                write(child)
        else:
            out.extend(nd._cbor_header(0xa0, len(value)))
            for key, child in sorted((nd._cbor_text(k), v) for k, v in value.items()):
                out.extend(key)
                write(child)
        nd._require(len(out) <= nd._MAX_CANONICAL, "E_CBOR_SIZE")

    write(nd._bounded_value(obj, nd._CBOR, 64))
    return bytes(out)


def _decode(raw, profile, depth):
    nd = _dispatch()

    def pairs(items):
        nd._require(len(items) == len(result := dict(items)), "E_JCS_DUP_KEY")
        return result

    def integer(token):
        nd._require(len(token) <= 17, "E_JCS_INT_RANGE")
        return nd._checked(int(token), profile, 0)

    def nonfinite(token):
        raise nd.NativeDispatchError("E_JCS_NONFINITE")

    try:
        obj = nd.json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite,
            parse_int=integer, parse_float=lambda token: nd._checked(float(token), profile, 0),
        )
    except RecursionError:
        raise nd._OracleDepthError("E_JCS_DEPTH") from None
    except ValueError:
        raise nd.NativeDispatchError("E_JCS_SYNTAX") from None
    return nd._checked(obj, profile, depth)


def _parse_strict(data, **kwargs):
    nd = _dispatch()
    # The wheel saturates unbounded Python integers before calling the i64
    # parser. Match its keyword validation order, including invalid profiles.
    for key, value in kwargs.items():
        if key == "profile":
            kwargs[key] = nd._profile(value)
        elif key in ("max_bytes", "max_depth"):
            kwargs[key] = nd._limit(value)
        else:
            raise TypeError("unexpected keyword argument")
    return nd._parse(data, **kwargs)


def _parse(data, *, profile=RFC, max_bytes=262144, max_depth=64):
    nd = _dispatch()
    profile = nd._profile(profile)
    max_bytes, depth = nd._i64(max_bytes), min(nd._i64(max_depth), 32 if profile == nd.V0 else 64)
    nd._require(max_bytes >= 0, "E_JCS_SIZE")
    raw = nd._bytes(data, max_bytes, "E_JCS_SIZE")
    nd._require(not raw.startswith(b"\xef\xbb\xbf"), "E_JCS_BOM")
    obj = nd._decode(raw, profile, depth)
    nd._require(profile != nd.V0 or nd._decoded_canonical(obj) == raw, "E_JCS_NONCANONICAL")
    return obj


def _compliance_seal_jsonl(data):
    from recursion_core.events import compliance_export as export

    if type(data) is not bytes:
        data = _dispatch()._bytes(data)
    try:
        summary = export._compute_seal_py(data, compact_only=True)
    except export.ComplianceExportError:
        return None  # The full parser supplies the original error and precedence.
    if summary is not None:
        return summary["line_count"], summary["first_digest"], summary["last_digest"], summary["seal"]
    return None


def _dsse_p256_verify(pubkey, message, sig, prehashed=False):
    from importlib import import_module

    nd = _dispatch()
    if type(prehashed) is not bool:
        raise TypeError("expected a bool")
    key, message, der = nd._bytes(pubkey, 65, "E_SIG_LEN"), nd._bytes(message), nd._bytes(sig, 72, "E_SIG_LEN")
    try:
        import_module("cryptography")
        errors = import_module("cryptography.exceptions")
        hashes = import_module("cryptography.hazmat.primitives.hashes")
        ec = import_module("cryptography.hazmat.primitives.asymmetric.ec")
        utils = import_module("cryptography.hazmat.primitives.asymmetric.utils")
        try:
            r, s = utils.decode_dss_signature(der)
            order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
            if s > order // 2 or utils.encode_dss_signature(r, s) != der:
                return False
            public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
            digest = hashes.SHA256()
            public.verify(der, message, ec.ECDSA(utils.Prehashed(digest) if prehashed else digest))
            return True
        except (ValueError, errors.InvalidSignature):
            return False
    except ImportError:
        raise nd.NativeDispatchError("E_MULTISIG_BACKEND_UNAVAILABLE", "P-256 requires cryptography") from None


def _ed25519(pubkey, msg, sig):
    from . import signing

    nd = _dispatch()
    pubkey, msg, sig = nd._bytes(pubkey, 32, "E_SIG_LEN"), nd._bytes(msg), nd._bytes(sig, 64, "E_SIG_LEN")
    nd._require(len(pubkey) == 32 and len(sig) == 64, "E_SIG_LEN")
    nd._require(int.from_bytes(sig[32:], "little") < signing._L, "E_SIG_S_NONCANONICAL")
    nd._require(signing._strict_ok(pubkey, sig), "E_SIG_SMALL_ORDER")
    return signing._oracle(False)(pubkey, sig, msg)


def _mldsa(pubkey, msg, sig, ctx=None):
    from . import signing

    nd = _dispatch()
    context = ctx is not None and nd._bytes(ctx, 255, "E_SIG_CTX_LEN")
    key, msg, sig = nd._bytes(pubkey, 1952, "E_SIG_LEN"), nd._bytes(msg), nd._bytes(sig, 3309, "E_SIG_LEN")
    nd._require(len(key) == 1952 and len(sig) == 3309, "E_SIG_LEN")
    nd._require(not context, "E_NATIVE_REQUIRED", "ML-DSA context")
    return signing._oracle(True)(key, sig, msg)


def _crc(data):
    from recursion_core.plugin_host import shm_ring

    nd = _dispatch()
    return shm_ring.mask_crc32c(shm_ring.crc32c(nd._bytes(data)))


_KEYED_HASH, _DERIVE_CONTEXT, _DERIVE_MATERIAL = 16, 32, 64


def _hash(data, *, key=None, derive_context=None, out_len=32):
    nd = _dispatch()
    nd._require(key is None or derive_context is None, "E_HASH_ARGS")
    nd._require(type(out_len) is int and 1 <= out_len <= nd._FRAME, "E_HASH_OUT_LEN")
    nd._require(key is None or len(key := nd._bytes(key, 32, "E_HASH_KEY_LEN")) == 32, "E_HASH_KEY_LEN")
    data = nd._bytes(data)
    if derive_context is not None:
        if not isinstance(derive_context, str):
            raise TypeError("expected a string")
        context = str.encode(derive_context, "utf-8")
        key = nd._blake3(context, None, nd._DERIVE_CONTEXT, 32)
        return nd._blake3(data, key, nd._DERIVE_MATERIAL, out_len)
    return nd._blake3(data, key, 0 if key is None else nd._KEYED_HASH, out_len)


def _compress(data, *, max_out):
    from recursion_core.events.turn_codec import lz4_block_compress

    nd = _dispatch()
    nd._require(0 < (max_out := nd._limit(max_out)) <= nd._FRAME, "E_LZ4_BOUND")
    return nd._bytes(lz4_block_compress(nd._bytes(data, nd._FRAME, "E_LZ4_BOUND")), max_out, "E_LZ4_BOUND")


def _decompress(data, *, expected_len, max_out=_FRAME):
    from recursion_core.events.turn_codec import TurnFrameError, lz4_block_decompress

    nd = _dispatch()
    data = nd._bytes(data, nd._FRAME, "E_LZ4_BOUND")
    expected_len, max_out = nd._limit(expected_len), nd._limit(max_out)
    nd._require(0 <= expected_len <= max_out <= nd._FRAME, "E_LZ4_BOUND")
    nd._require(expected_len <= len(data) * 255 + 16, "E_LZ4_RATIO")
    try:
        return lz4_block_decompress(data, expected_len)
    except TurnFrameError as exc:
        code = "E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT"
        raise nd.NativeDispatchError(code) from exc


def _blake3_256(data):
    nd = _dispatch()
    nd._require(len(data) <= nd._FRAME + 64, "E_ALLOC_BOUND")
    return nd._blake3(data, None, 0, 32)


def _blake3(data, key, flags, out_len):
    """BLAKE3 tree and root XOF for unkeyed, keyed and derive-key modes."""
    nd = _dispatch()
    iv = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    initial = iv if key is None else list(nd.struct.unpack("<8I", key))
    mask = 0xffffffff

    def rot(x, n):
        return (x >> n) | ((x << (32 - n)) & mask)

    def compress(cv, w, ctr, sz, fl):
        st = cv + iv[:4] + [ctr, 0, sz, fl]
        for _ in range(7):
            for p in range(8):
                sh, a = divmod(p, 4)
                b, c, d = (4 * j + (a + sh * j) % 4 for j in (1, 2, 3))
                for i, r, s in ((2 * p, 16, 12), (2 * p + 1, 8, 7)):
                    st[a] = (st[a] + st[b] + w[i]) & mask
                    st[d] = rot(st[d] ^ st[a], r)
                    st[c] = (st[c] + st[d]) & mask
                    st[b] = rot(st[b] ^ st[c], s)
            w = [w[i] for i in (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)]
        return [st[i] ^ st[i + 8] for i in range(8)] + [st[i + 8] ^ cv[i] for i in range(8)]

    # Retain the last block's input state. Only the root uses the output
    # block counter in place of the chunk index.
    def tree(start, count):
        if count > 1:
            left = 1 << ((count - 1).bit_length() - 1)
            a = compress(*tree(start, left))[:8]
            b = compress(*tree(start + left, count - left))[:8]
            return initial, a + b, 0, 64, flags | 4
        chunk, cv = data[start * 1024:(start + 1) * 1024], initial
        for off in range(0, len(chunk) or 1, 64):
            block = chunk[off:off + 64]
            words = nd.struct.unpack("<16I", block.ljust(64, b"\0"))
            mode = flags | int(off == 0)
            if off + 64 >= len(chunk):
                return cv, words, start, len(block), mode | 2
            cv = compress(cv, words, start, 64, mode)[:8]

    cv, words, _, size, mode = tree(0, max(1, (len(data) + 1023) // 1024))
    out = bytearray()
    for counter in range((out_len + 63) // 64):
        out.extend(nd.struct.pack("<16I", *compress(cv, words, counter, size, mode | 8)))
    return bytes(out[:out_len])


def _verify_and_hash(data, profile=RFC):
    nd = _dispatch()
    canon = nd._canonicalize(nd._parse(data, profile=profile), profile=profile)
    return canon, nd._blake3_256(canon)


def _ring(buf, role="consumer", mac_key=None, **kwargs):
    from recursion_core.plugin_host import shm_ring

    return shm_ring.ShmRing.attach(buf, role=role, mac_key=mac_key, **kwargs)


# Match the mesh inventory ceiling and cap retained byte results at 64 MiB.
_MAX_ITEMS, _MAX_OUTPUT = 65536, 64 * _FRAME


def _batch_items(items):
    nd = _dispatch()
    nd._require(type(items) is list or type(items) is tuple, "E_BATCH_BOUND")
    items = items[:nd._MAX_ITEMS + 1]
    nd._require(len(items) <= nd._MAX_ITEMS, "E_BATCH_BOUND")
    return items


def _blocks(values):
    nd = _dispatch()
    result, left = [], nd._MAX_OUTPUT
    for value in values:
        left -= len(value)
        nd._require(left >= 0, "E_BATCH_BOUND")
        result.append(value)
    return result


def _jcs_batch(items, *, profile=RFC):
    nd = _dispatch()
    items = nd._batch_items(items)
    profile = nd._profile(profile)
    return nd._blocks(nd._canonicalize(item, profile=profile) for item in items)


def _cbor_batch(items):
    nd = _dispatch()
    return nd._blocks(map(nd._cbor_canonicalize, nd._batch_items(items)))


def _hash_batch(items, *, key=None, derive_context=None, out_len=32):
    nd = _dispatch()
    items = nd._batch_items(items)
    if items:
        nd._require(key is None or derive_context is None, "E_HASH_ARGS")
        nd._require(type(out_len) is int and 1 <= out_len <= nd._FRAME, "E_HASH_OUT_LEN")
        if key is not None:
            key = nd._bytes(key, 32, "E_HASH_KEY_LEN")
    return nd._blocks(nd._hash(item, key=key, derive_context=derive_context, out_len=out_len) for item in items)


def _crc_batch(items):
    nd = _dispatch()
    return list(map(nd._crc, nd._batch_items(items)))


def _compress_batch(items, *, max_out):
    nd = _dispatch()
    return nd._blocks(nd._compress(item, max_out=max_out) for item in nd._batch_items(items))


def _decompress_batch(items, *, expected_lengths, max_out=_FRAME):
    nd = _dispatch()
    items, lengths = nd._batch_items(items), nd._batch_items(expected_lengths)
    nd._require(len(items) == len(lengths), "E_BATCH_BOUND")
    return nd._blocks(nd._decompress(item, expected_len=n, max_out=max_out) for item, n in zip(items, lengths))


def _snap_buf(v, cap=_FRAME + 64):
    nd = _dispatch()
    kind = type(v)
    if v is None or kind is bytes or kind is str or kind is int or kind is float or kind is bool:
        return v
    try:
        with _buffer_view(nd, v) as mv:
            return mv.tobytes() if mv.c_contiguous and mv.nbytes <= cap else v
    except (TypeError, ValueError, BufferError):
        return v


def _snap_obj(v, d=0, memo=None):
    nd = _dispatch()
    # Preserve sharing. Expanding a DAG here would bypass both encoders'
    # node budgets before either had a chance to reject the input.
    kind = type(v)
    if d > 64 or (kind is not dict and kind is not list and kind is not tuple):
        return v
    if memo is None:
        memo = {}
    oid = id(v)
    if oid in memo:
        return memo[oid][1]
    memo[oid] = (v, v)
    if kind is dict:
        result = v.copy()
        for k, x in result.items():
            # Invalid keys must reach validation without invoking __hash__ again.
            if type(k) is not str:
                break
            result[k] = nd._snap_obj(x, d + 1, memo)
    else:
        items = [nd._snap_obj(x, d + 1, memo) for x in v[:nd._MAX_CANONICAL + 1]]
        result = items if kind is list else tuple(items)
    memo[oid] = (v, result)
    return result


def _snap_call(pure, args, kwargs):
    nd = _dispatch()
    if pure in (nd._native_wave3_ops._tbw1_encode_lz4_frame, nd._native_wave3_ops._tbw1_verify_lz4_chain_batch):
        batch = pure is nd._native_wave3_ops._tbw1_verify_lz4_chain_batch
        buffers, oversized = {}, {}

        def snapshot(value, cap):
            if type(value) is bytes:
                return value
            key = id(value), cap
            if key not in buffers:
                try:
                    with _buffer_view(nd, value) as view:
                        if not view.c_contiguous:
                            return value
                        if view.nbytes > cap:
                            # Both implementations inspect only the length past this bound.
                            if cap not in oversized:
                                oversized[cap] = bytes(cap + 1)
                            return oversized[cap]
                        buffers[key] = value, view.tobytes()
                except (TypeError, ValueError, BufferError):
                    return value
            return buffers[key][1]

        def freeze(k, value):
            if not batch:
                return snapshot(value, _FRAME if k in (0, "canonical_json") else 32)
            if k in (2, "genesis_prev"):
                return snapshot(value, 32)
            if type(value) is not tuple and type(value) is not list:
                return value
            items = value[:nd._MAX_ITEMS + 1]
            if len(items) > nd._MAX_ITEMS:
                return items
            cap = _FRAME + 45 if k in (0, "frames") else 32
            return tuple(snapshot(item, cap) for item in items)

        return tuple(freeze(i, v) for i, v in enumerate(args)), {k: freeze(k, v) for k, v in kwargs.items()}
    if pure in nd._BATCH.values():
        def freeze(k, v):
            if k == "key":
                return nd._snap_buf(v, 32)
            if k not in (0, "items", "expected_lengths") or (type(v) is not list and type(v) is not tuple):
                return v
            items = v[:nd._MAX_ITEMS + 1]
            if k == "expected_lengths" or len(items) > nd._MAX_ITEMS:
                return items
            if pure in (nd._jcs_batch, nd._cbor_batch):
                return nd._snap_obj(items, d=-1)
            # Repeated views of the same object need only one private copy.
            buffers = {}
            for item in items:
                if id(item) not in buffers:
                    buffers[id(item)] = nd._snap_buf(item)
            return tuple(buffers[id(item)] for item in items)

        return tuple(freeze(i, v) for i, v in enumerate(args)), {k: freeze(k, v) for k, v in kwargs.items()}
    if pure in (nd._native_wave3_ops._wal_scan_frames, nd._native_wave3_ops._vfs_tree_digest):
        wal = pure is nd._native_wave3_ops._wal_scan_frames

        def freeze(k, v):
            if wal:
                return nd._snap_buf(v, 64 * nd._FRAME) if k in (0, "raw") else v
            if k in (0, "tag"):
                return nd._snap_buf(v, 4096)
            if k in (1, 2, 3, 4, "paths", "digests", "sizes", "modes") and type(v) is list:
                return tuple(v[:nd._MAX_ITEMS + 1])
            return v

        return tuple(freeze(i, v) for i, v in enumerate(args)), {k: freeze(k, v) for k, v in kwargs.items()}
    if pure is nd._canonicalize or pure is nd._cbor_canonicalize:
        args = tuple(nd._snap_obj(a) for a in args)
        if kwargs:
            kwargs = {k: nd._snap_obj(v) if k == "obj" else v for k, v in kwargs.items()}
        return args, kwargs
    if pure in nd._native_mesh.OPS.values():
        buffers = {
            "bao_create_outboard": (0, "data"),
            "bao_encode_range": (0, "payload", 2, "outboard"),
            "bao_verify_range": (2, "encoded"),
        }.get(pure.__name__, ())

        def freeze(k, v):
            return nd._snap_buf(v, nd._native_mesh.PROOF_CAP) if k in buffers else nd._snap_obj(v)

        return tuple(freeze(i, v) for i, v in enumerate(args)), {k: freeze(k, v) for k, v in kwargs.items()}
    if pure in (nd._hash, nd._parse_strict, nd._verify_and_hash, nd._ed25519, nd._mldsa,
                nd._crc, nd._compress, nd._decompress, nd._dsse_p256_verify, nd._compliance_seal_jsonl):
        cap = nd._FRAME + 64
        if pure is nd._parse_strict and kwargs:
            max_bytes = kwargs.get("max_bytes")
            if type(max_bytes) is int and max_bytes > cap:
                cap = max_bytes
        args = tuple(nd._snap_buf(a, cap) for a in args)
        if kwargs:
            kwargs = {k: nd._snap_buf(v, cap) for k, v in kwargs.items()}
    return args, kwargs
