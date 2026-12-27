"""CSLRING2. One producer and one consumer per region. Publish the cursor last."""

from __future__ import annotations

import ctypes, enum, errno, hmac, itertools, mmap, os, platform, re
import secrets, socket, stat, struct, sys, threading, time, weakref
from collections import deque
from contextlib import ExitStack
from types import BuiltinMethodType
from typing import NamedTuple

from recursion_core import _native
from recursion_core.approvals.effects import EffectRefused, read_json_strict, text_of

try: import fcntl
except ImportError: fcntl = None
try: from recursion_core.plugin_security import _native_dispatch as _nd
except ImportError: _nd = None

# Linux ABI values for Python builds without the seal constants.
F_ADD_SEALS, F_GET_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033), getattr(fcntl, "F_GET_SEALS", 1034)
F_SEAL_SEAL, F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SEAL", 0x0001), getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
F_SEAL_GROW, F_SEAL_EXEC = getattr(fcntl, "F_SEAL_GROW", 0x0004), getattr(fcntl, "F_SEAL_EXEC", 0x0020)
MFD_NOEXEC_SEAL = getattr(os, "MFD_NOEXEC_SEAL", 0x0008)

MAGIC, VER_MAJOR, VER_MINOR = b"CSLRING2", 2, 0
CTRL_LEN, REC_ALIGN, DATA_OFF = 256, 64, 4096
MIN_DATA_LEN, MAX_DATA_LEN = 4 * 1024 * 1024, 256 * 1024 * 1024
MAX_FRAME_BYTES, MAX_CURSOR = 1048576, 1 << 63
FLAG_MAC_BLAKE3, FLAG_CRC_REQUIRED, FLAG_V1_FRAME_PAYLOAD, FLAG_VALID_MASK = 1, 2, 4, 7
KIND_V1_FRAME, KIND_CONTROL, KIND_PAD = 1, 2, 0xFFFF
RFLAG_HAS_TAG = 1
STATE_RUN, STATE_DRAIN, STATE_DEAD = 0, 1, 2
OFFER_NAME, ACCEPT_NAME, OFFER_TIMEOUT_MS = "host.ring.v2.offer", "host.ring.v2.accept", 2000
MAC_CONTEXT = "csl.ring.v2 mac key"
_STATIC, _RECORD = struct.Struct("<8sHHIIIQQQQII"), struct.Struct("<IHHQQII")
_SEALS = ("F_SEAL_GROW", "F_SEAL_SEAL", "F_SEAL_SHRINK")
_U32 = 0xFFFFFFFF
_CORRUPT = "E_RING_FRAME_CORRUPT"

class ShmRingError(RuntimeError):
    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")

def _require(ok, code, detail):
    if not ok: raise ShmRingError(code, detail)

def _entry(c):
    for _ in range(8): c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
    return c
_TABLE = tuple(map(_entry, range(256)))
def _crc_slices():
    # Each successive table advances the byte's contribution by one zero byte.
    rows = [_TABLE]
    for _ in range(7): rows.append(tuple(_TABLE[c & 255] ^ (c >> 8) for c in rows[-1]))
    return tuple(rows)

_CRC_SLICES, _CRC_BLOCK = _crc_slices(), struct.Struct("<I4B")
_ORIG_NATIVE, _ORIG_PROBE, _ORIG_FT, _ORIG_GIL, _IS_FT = _native, _native.probe, _native.free_threaded_build, getattr(sys, "_is_gil_enabled", None), _native.free_threaded_build()
_CRC_FAST = (None, None, None)  # (key, module, is_fork_poisoned)
# Read CPython's live environment without re-encoding both keys on every CRC.
_CRC_ENV = os.environ if type(os.environ) is getattr(os, "_Environ", None) and hasattr(os.environ, "_data") else None
if _CRC_ENV is not None:
    _SWITCH_KEY, _SHADOW_KEY = map(_CRC_ENV.encodekey, (_native.SWITCH, "RECURSION_NATIVE_SHADOW"))
    _SHADOW_ON = _CRC_ENV.encodevalue("1")

def crc32c(data, crc=0):
    crc ^= _U32
    if isinstance(data, memoryview): data = data.cast("B") if data.c_contiguous else data.tobytes()
    t0, t1, t2, t3, t4, t5, t6, t7 = _CRC_SLICES
    end = len(data) & ~7
    if end:
        blocks = data if end == len(data) else memoryview(data)[:end]
        for word, e, f, g, h in _CRC_BLOCK.iter_unpack(blocks):
            a, b, c, d = (word ^ crc).to_bytes(4, "little")
            crc = t7[a] ^ t6[b] ^ t5[c] ^ t4[d] ^ t3[e] ^ t2[f] ^ t1[g] ^ t0[h]
        data = data[end:]
    for b in data: crc = t0[(crc ^ b) & 255] ^ (crc >> 8)
    return crc ^ _U32

def mask_crc32c(crc): return (((crc >> 15) | (crc << 17)) + 0xA282EAD8) & _U32
def unmask_crc32c(masked):
    rot = (masked - 0xA282EAD8) & _U32
    return ((rot >> 17) | (rot << 15)) & _U32

def _backend():
    if _nd is not None and _native is _ORIG_NATIVE and _native.probe is _ORIG_PROBE: return _nd._probe_checked()
    return None if (mod := _native.probe()) is None else (_nd._admit_probed(mod) if _nd is not None else mod)

def crc32c_masked(data):
    global _CRC_FAST
    if _nd is not None and _native is _ORIG_NATIVE and _native.probe is _ORIG_PROBE and os.environ is _CRC_ENV:
        k = (os.getpid(), _CRC_ENV._data.get(_SWITCH_KEY), id(_native.probe), id(sys.modules.get(_native.MODULE)))
        ck, cmod, cpoison = _CRC_FAST
        if (k == ck and _CRC_ENV._data.get(_SHADOW_KEY) != _SHADOW_ON and not (_nd._GIL_REENABLED or _nd._SHADOW_DISABLED)
                and _native.free_threaded_build is _ORIG_FT and getattr(sys, "_is_gil_enabled", None) is _ORIG_GIL
                and (not _IS_FT or (_ORIG_GIL is not None and _ORIG_GIL() is False))
                and getattr(cmod, "is_fork_poisoned", None) is cpoison and not cpoison()):
            return cmod.crc32c_masked(data if type(data) is bytes else bytes(data))
    else: k = None
    if (mod := _backend()) is None: return mask_crc32c(crc32c(data))
    is_module = _nd is not None and isinstance(mod, _nd.types.ModuleType)
    if is_module and os.environ.get("RECURSION_NATIVE_SHADOW") == "1": return _nd.impl("crc32c_masked")(data)
    if not (fn := getattr(mod, "crc32c_masked", None)): return mask_crc32c(crc32c(data))
    if (is_module and k is not None and callable(poison := getattr(mod, "is_fork_poisoned", None))
            and not poison() and _native.free_threaded_build is _ORIG_FT and getattr(sys, "_is_gil_enabled", None) is _ORIG_GIL):
        now = (os.getpid(), _CRC_ENV._data.get(_SWITCH_KEY), id(_native.probe), id(sys.modules.get(_native.MODULE)))
        if k[:3] == now[:3] and now[3] in (k[3], id(mod)): _CRC_FAST = now, mod, poison
    return fn(data if type(data) is bytes else bytes(data))

def _lz4(data, max_out, expected_len=None):
    compress = expected_len is None
    _require(type(max_out) is int and (1 if compress else expected_len) <= max_out <= MAX_FRAME_BYTES,
             "E_LZ4_BOUND", "size")
    with memoryview(data) as view:
        _require(view.nbytes <= MAX_FRAME_BYTES, "E_LZ4_BOUND", "input")
        if _nd is None: raw = bytes(view)
    if _nd is not None:
        _require(getattr(_backend(), "MAX_FRAME_BYTES", MAX_FRAME_BYTES) == MAX_FRAME_BYTES, "E_LZ4_BOUND", "ABI")
        if compress: return _nd.impl("lz4_compress_bounded")(data, max_out=max_out)
        return _nd.impl("lz4_decompress_bounded")(data, expected_len=expected_len, max_out=max_out)
    from recursion_core.events.turn_codec import TurnFrameError, lz4_block_compress, lz4_block_decompress
    if not compress:
        _require(expected_len <= len(raw) * 255 + 16, "E_LZ4_RATIO", "ratio")
        try: return lz4_block_decompress(raw, expected_len)
        except TurnFrameError as exc:
            reason = "E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT"
            raise ShmRingError(reason, "block") from exc
    result = lz4_block_compress(raw)
    _require(len(result) <= max_out, "E_LZ4_BOUND", "output")
    return result

def lz4_compress_bounded(data, *, max_out=MAX_FRAME_BYTES): return _lz4(data, max_out)

def lz4_decompress_bounded(data, *, expected_len, max_out=MAX_FRAME_BYTES):
    _require(type(expected_len) is int and expected_len >= 0, "E_LZ4_BOUND", "length")
    return _lz4(data, max_out, expected_len)

def _blake(data, *, key=None):
    fn = getattr(_backend(), "blake3_hash", None)
    if fn: return fn(data, key=key) if key is not None else fn(data, derive_context=MAC_CONTEXT)
    try: from blake3 import blake3
    except ImportError as exc: raise ShmRingError("E_RING_MAC_UNAVAILABLE", "BLAKE3 required") from exc
    return (blake3(data, key=key) if key is not None else blake3(data, derive_key_context=MAC_CONTEXT)).digest()

def derive_mac_key(session_secret: bytes) -> bytes: return _blake(session_secret)

def compute_record_tag(mac_key: bytes, ring_id: int, rec_hdr24: bytes, payload: bytes) -> bytes:
    _require(isinstance(mac_key, bytes) and len(mac_key) == 32, "E_RING_MAC_UNAVAILABLE", "key length")
    return _blake(MAGIC + struct.pack("<Q", ring_id) + rec_hdr24 + payload, key=mac_key)

def _length(n): return type(n) is int and MIN_DATA_LEN <= n <= MAX_DATA_LEN and not n & (n - 1)

def build_descriptor(ring_id=None, *, transport="memfd", data_len=MIN_DATA_LEN, epoch_base=1,
                     mac_blake3=False, producer_principal="host:local", consumer_principal="agent:local",
                     section_name_nonce=None):
    d = dict(schema="csl.causal-ring/v2", ring_id=str(secrets.randbits(64) if ring_id is None else ring_id),
             transport=transport, data_off=DATA_OFF, data_len=data_len, rec_align=REC_ALIGN,
             flags=dict(mac_blake3=mac_blake3, crc_required=True, v1_frame_payload=True),
             epoch_base=str(epoch_base), max_frame_bytes=MAX_FRAME_BYTES,
             producer_principal=producer_principal, consumer_principal=consumer_principal)
    if transport == "memfd": d["seals"] = list(_SEALS)
    if transport == "win32_section" or section_name_nonce is not None:
        d["section_name_nonce"] = secrets.token_hex(16) if section_name_nonce is None else section_name_nonce
    return validate_descriptor(d)

def validate_descriptor(desc: dict) -> dict:
    def check(ok): _require(ok, "E_RING_DESCRIPTOR", "invalid causal ring descriptor")

    check(type(desc) is dict and len(desc) == 12 and desc.get("schema") == "csl.causal-ring/v2")
    for field in ("ring_id", "epoch_base"):
        value = desc.get(field)
        check(type(value) is str and re.fullmatch("0|[1-9][0-9]{0,19}", value) and int(value) < 1 << 64)
    for field in ("producer_principal", "consumer_principal"):
        value = desc.get(field)
        check(type(value) is str and re.fullmatch("(agent|host):[a-z0-9][a-z0-9._-]{0,63}", value))
    for field, n in (("data_off", DATA_OFF), ("rec_align", REC_ALIGN), ("max_frame_bytes", MAX_FRAME_BYTES)):
        check(type(desc.get(field)) is int and desc[field] == n)
    flags = desc.get("flags")
    check(_length(desc.get("data_len")) and type(flags) is dict and len(flags) == 3
          and flags.get("crc_required") is True and flags.get("v1_frame_payload") is True
          and type(flags.get("mac_blake3")) is bool)
    if desc.get("transport") == "memfd": check(desc.get("seals") == list(_SEALS))
    else:
        nonce = desc.get("section_name_nonce")
        check(desc.get("transport") == "win32_section" and type(nonce) is str and re.fullmatch("[0-9a-f]{32}", nonce))
    return desc

def make_v2_offer(descriptor):
    return text_of(dict(kind=OFFER_NAME, descriptor=validate_descriptor(descriptor))).encode("utf-8")

def negotiate_v2(send_fn, recv_fn, descriptor, *, timeout_ms=OFFER_TIMEOUT_MS):
    try:
        send_fn(make_v2_offer(descriptor))
        deadline = time.monotonic_ns() + timeout_ms * 1_000_000
        reply = recv_fn(timeout_ms)
        if time.monotonic_ns() > deadline: return False, None
        if isinstance(reply, bytes): reply = read_json_strict(reply.decode("utf-8"))
        if reply == {"kind": ACCEPT_NAME} or reply == ACCEPT_NAME: return True, descriptor
    except (OSError, EOFError, EffectRefused, ValueError): pass
    return False, None

class ExecutionMode(enum.Enum):
    NATIVE = "NATIVE"
    PY_TSO = "PY_TSO"
    PY_VALIDATED = "PY_VALIDATED"

class RingRecord(NamedTuple):
    data: bytes
    seq: int
    epoch: int
    kind: int

    payload = property(lambda record: record.data)

class RingLease:
    __slots__ = ("_ring", "_native", "_ticket", "data", "seq", "epoch", "kind")

    def __init__(self, ring, data, seq, epoch, kind, native=None):
        self._ring, self._native, self._ticket = ring, native, None
        self.data, self.seq, self.epoch, self.kind = data.toreadonly(), seq, epoch, kind

    def release(self): self._ring._release(self)

    def __enter__(self): return self

    def __exit__(self, *exc): self.release()

class _NativeRingLease(RingLease):
    __slots__ = ("_meta",)
    seq = property(lambda self: self._native.seq if self._native is not None else self._meta[0])
    epoch = property(lambda self: self._native.epoch if self._native is not None else self._meta[1])
    kind = property(lambda self: self._native.kind if self._native is not None else self._meta[2])

_NEW_RECORD, _NEW_LEASE = tuple.__new__, object.__new__

def _translate(exc):
    code = getattr(exc, "code", None)
    if isinstance(exc, ShmRingError) or not code: raise
    raise ShmRingError(code, getattr(exc, "detail", str(exc))) from exc

def _word(index): return property(lambda ring: ring._words[index])

def _aligned(n): return (n + REC_ALIGN - 1) & -REC_ALIGN

def _check_seals(checker):
    if checker is not None:
        try: ok = checker()
        except OSError as exc:
            raise ShmRingError("E_RING_SEAL_DRIFT", "seal query failed") from exc
        _require(ok, "E_RING_SEAL_DRIFT", "seal set changed")

def _commit(value, last):
    if value is None: return
    try:
        valid = (type(value) is tuple and len(value) == 2 and
                 (last is None or (value != last and value[0] >= last[0] and value[1] >= last[1])))
    except TypeError: valid = False
    _require(valid, "E_RING_ROLLBACK", "non-monotonic causal commit")

class ShmRing:
    head, prod_seq, prod_epoch = _word(8), _word(9), _word(10)
    tail, cons_seq, cons_epoch = _word(16), _word(17), _word(18)
    retire_epoch, run_state = _word(24), _word(26)
    pins_live = property(lambda self: self._pins[0])
    pins_prev = property(lambda self: self._pins[1])
    # CPython 3.14t count has no pickle/copy support. Read the snapshot only for diagnostics.
    pins_issued = property(lambda self: int(repr(self._issued).removeprefix("count(").removesuffix(")")))
    pins_released = property(lambda self: int(repr(self._released).removeprefix("count(").removesuffix(")")))

    @classmethod
    def create(cls, buf, *, data_len=MIN_DATA_LEN, ring_id=None, epoch_base=1, mac_key=None,
               role="both", descriptor=None, seal_checker=None):
        if descriptor is not None: validate_descriptor(descriptor)
        if ring_id is None:
            ring_id = secrets.randbits(64) if descriptor is None else int(descriptor["ring_id"])
        _require(_length(data_len) and type(ring_id) is int and 0 <= ring_id < 1 << 64
                 and type(epoch_base) is int and 0 < epoch_base < 1 << 64, "E_SHM_BAD_HEADER", "geometry")
        flags = FLAG_CRC_REQUIRED | FLAG_V1_FRAME_PAYLOAD | int(mac_key is not None)
        with memoryview(buf).cast("B") as raw:
            _require(len(raw) == DATA_OFF + data_len and not raw.readonly, "E_SHM_SIZE", "region")
            raw[:CTRL_LEN] = bytes(CTRL_LEN)
            _STATIC.pack_into(raw, 0, MAGIC, VER_MAJOR, VER_MINOR, CTRL_LEN, flags, REC_ALIGN,
                              DATA_OFF, data_len, ring_id, epoch_base, 0, 0)
            struct.pack_into("<I", raw, 56, crc32c_masked(raw[:56]))
            struct.pack_into("<Q56xQ", raw, 80, epoch_base, epoch_base)
        return cls.attach(buf, mac_key=mac_key, role=role, descriptor=descriptor, seal_checker=seal_checker)

    @classmethod
    def attach(cls, buf, *, mac_key=None, role="consumer", descriptor=None, seal_checker=None):
        _check_seals(seal_checker)
        raw = memoryview(buf).cast("B")
        _require(len(raw) >= DATA_OFF and not raw.readonly and ctypes.addressof(ctypes.c_char.from_buffer(raw)) % 8 == 0,
                 "E_SHM_SIZE", "writable aligned region required")
        ctrl = bytes(raw[:CTRL_LEN])
        magic, major, minor, size, flags, align, off, n, rid, base, crc, reserved = _STATIC.unpack_from(ctrl)
        required = FLAG_CRC_REQUIRED | FLAG_V1_FRAME_PAYLOAD
        _require(not flags & ~FLAG_VALID_MASK and flags & required == required, "E_RING_BAD_FLAGS", "control flags")
        _require((magic, major, minor, size, align, off) == (MAGIC, VER_MAJOR, VER_MINOR, CTRL_LEN, REC_ALIGN, DATA_OFF)
                 and _length(n) and base and not reserved and crc == crc32c_masked(ctrl[:56])
                 and not any(ctrl[96:128] + ctrl[160:192] + ctrl[216:]) and len(raw) == off + n
                 and role in ("producer", "consumer", "both"), "E_SHM_BAD_HEADER", "invalid control block")
        tagged = flags & FLAG_MAC_BLAKE3
        if descriptor is not None:
            d = validate_descriptor(descriptor)
            _require((int(d["ring_id"]), int(d["epoch_base"]), d["data_len"], d["flags"]["mac_blake3"])
                     == (rid, base, n, tagged), "E_RING_DESCRIPTOR", "header mismatch")
        _require(bool(tagged) == (mac_key is not None), "E_RING_MAC_UNAVAILABLE", "MAC policy mismatch")
        if tagged: compute_record_tag(mac_key, rid, bytes(24), b"")
        self = cls()
        self._buf, self._words, self._pins = raw, raw[:CTRL_LEN].cast("Q"), raw[200:208].cast("I")
        self._resources, self._lock, self._pending = ExitStack(), threading.Lock(), deque()
        self._write_commit = self._read_commit = None
        self._issued, self._released = itertools.count(), itertools.count()
        self._next, self._seq = self.tail, self.cons_seq
        self.ring_id, self.data_len, self.flags, self.role = rid, n, flags, role
        self._key, self._tagged, self.seal_checker = mac_key, tagged, seal_checker
        self.descriptor, self._closed = descriptor, False
        _require(sys.byteorder == "little" and self.run_state <= STATE_DEAD and
                 self.prod_epoch >= base and self.cons_epoch >= base, "E_SHM_BAD_HEADER", "state")
        backend = _backend()
        # Native leases require the dispatcher's release helper.
        native = getattr(backend, "NativeSpscRing", None) if _nd is not None else None
        self._native_crc = getattr(backend, "crc32c_masked", None)
        try: self._native = native.attach(buf, role, mac_key) if native else None
        except Exception as exc: _translate(exc)
        self._native_push, self._native_pop, self._native_pop_lease = (
            (ring.try_push, ring.try_pop, ring.pop_lease) if (ring := self._native) is not None else (None, None, None))
        self._fast = ring is not None and isinstance(self._native_push, BuiltinMethodType)
        error = getattr(backend, "NativeContractError", None)
        self._contract_errors = (ShmRingError, error) if isinstance(error, type) else ShmRingError
        # Legacy adapters can return three fields and need serialized lease accounting.
        self._compat_lock = threading.Lock() if ring is not None and not self._fast else None
        self.mode = (ExecutionMode.NATIVE if native else ExecutionMode.PY_TSO
                     if platform.machine() in ("x86_64", "AMD64") else ExecutionMode.PY_VALIDATED)
        return self

    def _usable(self, role):
        _require(not self._closed and self.role in ("both", role), _CORRUPT, "closed or wrong role")
        _require((state := self.run_state) == STATE_RUN or role == "consumer" and state == STATE_DRAIN,
                 "E_RING_DEAD" if role == "consumer" and state == STATE_DEAD else _CORRUPT, "inactive")

    def _checksum(self, header, body, tag=b""):
        if self._native_crc: return crc32c_masked(b"".join((header, body, tag)))
        value = crc32c(body, crc32c(header))
        return mask_crc32c(crc32c(tag, value) if tag else value)

    def _write(self, cursor, seq, kind, payload):
        start = DATA_OFF + (cursor & (self.data_len - 1))
        hdr = struct.pack("<IHHQQ", len(payload), kind, self._tagged, seq, self.prod_epoch)
        tag = compute_record_tag(self._key, self.ring_id, hdr, payload) if self._tagged else b""
        end = start + 32 + len(payload)
        self._buf[start:start + 24] = hdr
        struct.pack_into("<II", self._buf, start + 24, self._checksum(hdr, payload, tag), 0)
        self._buf[start + 32:end] = payload
        stop = _aligned(end + len(tag))
        self._buf[end:stop] = tag.ljust(stop - end, b"\0")

    def push(self, kind, payload, *, commit_tuple=None) -> int | None:
        push_fn = self._native_push if self._fast and self.role != "consumer" and self.seal_checker is None and commit_tuple is None else None
        if push_fn is None: self._usable("producer")
        # PyO3 accepts bool as u16 and raises OverflowError outside its range.
        if type(kind) is not int or kind not in (KIND_V1_FRAME, KIND_CONTROL):
            raise ShmRingError("E_RING_BAD_KIND", "kind")
        if type(payload) is not bytes:
            with memoryview(payload) as view:
                _require(view.nbytes <= MAX_FRAME_BYTES, "E_RING_OVERSIZE", "payload"); payload = bytes(view)
        _require(self.retire_epoch < self.prod_epoch, "E_RING_STALE_EPOCH", "retired producer epoch")
        if push_fn is not None:
            try: return push_fn(kind, payload)
            except Exception as exc:
                _require(len(payload) <= MAX_FRAME_BYTES, "E_RING_OVERSIZE", "payload"); _translate(exc)
        _require(len(payload) <= MAX_FRAME_BYTES, "E_RING_OVERSIZE", "payload")
        head, tail = self.head, self.tail
        _require(head < MAX_CURSOR, "E_RING_EXHAUSTED", "cursor")
        _require(0 <= head - tail <= self.data_len and (head | tail) % REC_ALIGN == 0, _CORRUPT, "cursors")
        _commit(commit_tuple, self._write_commit)
        if (native_push := self._native_push) is not None:
            try: seq = native_push(kind, payload)
            except Exception as exc: _translate(exc)
        else:
            overhead = 32 + 32 * self._tagged
            total = _aligned(overhead + len(payload))
            remaining = self.data_len - (head & (self.data_len - 1))
            pad = remaining if remaining < total else 0
            if head + pad + total - tail > self.data_len: return None
            seq = self.prod_seq
            _require(head + pad < MAX_CURSOR and seq + bool(pad) < (1 << 64) - 1,
                     "E_RING_EXHAUSTED", "cursor or sequence")
            if pad:
                self._write(head, seq, KIND_PAD, bytes(pad - overhead))
                seq += 1
            self._write(head + pad, seq, kind, payload)
            self._words[9], self._words[11] = seq + 1, time.monotonic_ns()
            self._words[8] = head + pad + total
        if seq is not None and commit_tuple is not None: self._write_commit = commit_tuple
        return seq

    def push_many(self, frames):
        seqs = []
        for kind, data in frames:
            if (seq := self.push(kind, data)) is None: break
            seqs.append(seq)
        return seqs

    def pop_many(self, max_items=64):
        records = []
        for _ in range(max_items):
            if (item := self.pop()) is None: break
            records.append(item)
        return records

    def _read(self, head, lease):
        pos = self._next & (self.data_len - 1)
        _require(not (head | self._next) % REC_ALIGN, _CORRUPT, "unaligned cursor")
        start = DATA_OFF + pos
        header = bytes(self._buf[start:start + 32])
        size, kind, flags, seq, epoch, crc, reserved = _RECORD.unpack(header)
        _require(size <= MAX_FRAME_BYTES, "E_RING_OVERSIZE", "payload")
        length = 32 + size + (32 if flags & RFLAG_HAS_TAG else 0)
        total = _aligned(length)
        _require(total <= head - self._next <= self.data_len and pos + total <= self.data_len, _CORRUPT, "bounds")
        view = self._buf[start + 32:start + length]
        body = view if lease else bytes(view)
        _require(self._checksum(header[:24], body) == crc, "E_RING_CRC", "checksum")
        _require(not reserved and seq == self._seq < (1 << 64) - 1, _CORRUPT, "reserved or sequence")
        _require(kind in (KIND_V1_FRAME, KIND_CONTROL, KIND_PAD), "E_RING_BAD_KIND", "kind")
        _require(flags == self._tagged, "E_RING_BAD_FLAGS", "tag bit")
        _require(self.retire_epoch < epoch <= self.prod_epoch, "E_RING_STALE_EPOCH", "retired or future")
        _require(kind != KIND_PAD or pos + length == self.data_len, _CORRUPT, "padding")
        payload = body[:size] if flags else body
        if flags:
            expected = compute_record_tag(self._key, self.ring_id, header[:24], payload)
            _require(hmac.compare_digest(body[size:], expected), _CORRUPT, "authentication")
        return payload, seq, epoch, kind, total

    def _publish(self):
        # Each entry names the cursor *after* a validated record, including PAD.
        if not self._pending or self._pending[0][0]: return
        while self._pending and not self._pending[0][0]:
            _, tail, seq = self._pending.popleft()
        self._words[17], self._words[19] = seq, time.monotonic_ns()
        self._words[16] = tail

    def _pop_error(self, err):
        # A checker may raise its own exception with a code attribute. Keep its identity.
        if self.seal_checker is not None and not isinstance(err, self._contract_errors): raise
        if not self._closed and getattr(err, "code", None) in ("E_RING_ROLLBACK", "E_RING_CRC", _CORRUPT, "E_RING_OVERSIZE"):
            try: self._words[26] = STATE_DEAD
            except ValueError: pass
        _translate(err)

    def _take_python(self, lease):
        if not self._pending: self._next, self._seq = self.tail, self.cons_seq
        while (head := self.head) != self._next:
            try: fields = self._read(head, lease)
            except ShmRingError as err:
                if self.mode != ExecutionMode.PY_VALIDATED or err.detail == "authentication": raise
                try: fields = self._read(self.head, False)
                except ShmRingError as exc:
                    if exc.detail == "authentication": raise
                    raise ShmRingError("E_RING_CRC", "unstable copy") from exc
            data, seq, epoch, kind, total = fields
            try: _check_seals(self.seal_checker)
            except BaseException:
                self._words[26] = STATE_DEAD
                raise
            pin = None
            if lease and kind != KIND_PAD:
                _require(epoch == self.cons_epoch, "E_LEASE_STALE_EPOCH", "consumer epoch")
                pin = RingLease(self, data, seq, epoch, kind)
                self._pins[0] += 1
            self._next += total
            self._seq += 1
            if pin or self._pending:
                ticket = [pin is not None, self._next, self._seq]
                self._pending.append(ticket)
                if pin: pin._ticket = ticket
            else:
                self._words[17], self._words[19] = self._seq, time.monotonic_ns()
                self._words[16] = self._next
            if kind != KIND_PAD: return pin or RingRecord(data, seq, epoch, kind)
        return None

    def _wrap_lease(self, item, fast=False):
        try:
            if not fast:
                with memoryview(item) as view:
                    return RingLease(self, view, item.seq, item.epoch, item.kind, item)
            pin = _NEW_LEASE(_NativeRingLease)
            pin._ring, pin._native, pin._ticket, pin._meta, pin.data = self, item, None, None, memoryview(item).toreadonly()
            return pin
        except BaseException as exc:
            try: item.release()
            except BaseException as cleanup:
                exc.add_note(f"Native lease cleanup failed: {type(cleanup).__name__}")
            raise

    def _take(self, lease, commit=None):
        try:
            _commit(commit, self._read_commit)
            if self._native is None: return self._take_python(lease)
            # Rust checks the private read before committing the tail or issuing a pin.
            args = (self.seal_checker,) if self.seal_checker is not None else ()
            item = self._native.pop_lease(*args) if lease else self._native.try_pop(*args)
        except Exception as err: self._pop_error(err)
        if item is None: return None
        if lease: return self._wrap_lease(item)
        seq, epoch, kind, data = item if len(item) == 4 else (item[0], self.cons_epoch, *item[1:])
        return RingRecord(data, seq, epoch, kind)

    def _pop(self, lease, commit):
        with self._lock if self.seal_checker is not None else self._compat_lock or self._lock:
            _require(not self._closed, _CORRUPT, "closed")
            _check_seals(self.seal_checker)
            self._usable("consumer")
            _require(not lease or self.mode != ExecutionMode.PY_VALIDATED, "E_LEASE_STALE_EPOCH", "copy only")
            item = self._take(lease, commit)
            if item is None: return None
            if lease: next(self._issued)
            if commit is not None: self._read_commit = commit
            return item

    def pop(self, *, commit_tuple=None) -> RingRecord | None:
        pop_fn = self._native_pop if self._fast and self.seal_checker is None and commit_tuple is None else None
        if pop_fn is None: return self._pop(False, commit_tuple)
        if self.role == "producer": raise ShmRingError(_CORRUPT, "wrong role")
        try: item = pop_fn()
        except Exception as exc: self._pop_error(exc)
        return None if item is None else _NEW_RECORD(RingRecord, (item[3], item[0], item[1], item[2]))

    def pop_lease(self, *, commit_tuple=None) -> RingLease | None:
        lease_fn = self._native_pop_lease if self._fast and self.seal_checker is None and commit_tuple is None else None
        if lease_fn is None: return self._pop(True, commit_tuple)
        if self.role == "producer": raise ShmRingError(_CORRUPT, "wrong role")
        try: item = lease_fn()
        except Exception as exc: self._pop_error(exc)
        if item is None: return None
        pin = self._wrap_lease(item, True); next(self._issued); return pin

    def _release(self, lease):
        if lease._native is not None:
            try:
                if self._fast and self.seal_checker is None: return _nd._release(lease)
                with self._lock if self.seal_checker is not None else self._compat_lock or self._lock:
                    if lease.data is None: return
                    _nd._release(lease)
                    if self.seal_checker is not None: self.check_pin_conservation()
            except Exception as exc: _translate(exc)
            return
        if not hasattr(lease, "_ticket"): return
        with self._lock:
            if lease.data is None: return
            lease.data.release()
            lease.data = None
            self._pins[self.cons_epoch - lease.epoch] -= 1
            lease._ticket[0] = False
            self._publish()
            next(self._released)
            self.check_pin_conservation()

    def advance_prod_epoch(self) -> int:
        self._usable("producer")
        if self._native and self.role == "producer":
            try: return self._native.advance_epoch()
            except Exception as exc: _translate(exc)
        _require(self.prod_epoch < (1 << 64) - 1, "E_RING_EXHAUSTED", "epoch")
        self._words[10] += 1
        return self.prod_epoch

    def advance_cons_epoch(self) -> int:
        with self._lock:
            self._usable("consumer")
            if self._native and self.role == "consumer":
                try: return self._native.advance_epoch()
                except Exception as exc: _translate(exc)
            _require(not self.pins_prev and self.cons_epoch < (1 << 64) - 1, "E_RING_STALE_EPOCH", "previous pins")
            self._pins[1], self._pins[0] = self.pins_live, 0
            self._words[18] += 1
            return self.cons_epoch

    def retire(self, epoch: int) -> int:
        self._usable("producer")
        _require(type(epoch) is int and self.retire_epoch <= epoch < self.cons_epoch
                 and (epoch < self.cons_epoch - 1 or not self.pins_prev), "E_RING_STALE_EPOCH", "pinned or stale")
        if self._native:
            try: _require(self._native.retire(epoch), "E_RING_STALE_EPOCH", "retirement denied")
            except Exception as exc: _translate(exc)
        else:
            self._words[24] = epoch
        return epoch

    def check_pin_conservation(self):
        _require(self.pins_issued - self.pins_released == self.pins_live + self.pins_prev,
                 "E_RING_PIN_LEAK", "pin accounting")

    def close(self):
        with self._lock:
            if self._closed: return
            if self.role != "producer":
                self.check_pin_conservation()
                _require(not (self.pins_live or self.pins_prev), "E_RING_PIN_LEAK", "outstanding leases")
            if (native := self._native) is not None and hasattr(native, "close"):
                try: native.close()
                except Exception as exc: _translate(exc)
            self._closed, self._native, self._key, self._fast = True, None, None, False
            self._native_push = self._native_pop = self._native_pop_lease = None
            for view in (self._pins, self._words, self._buf): view.release()
            self._resources.close()

def golden_v2_vector() -> bytes:
    """Control and first record, with the monotonic heartbeat normalized to zero."""
    buf = bytearray(DATA_OFF + MIN_DATA_LEN)
    ring = ShmRing.create(buf, ring_id=0x0102030405060708)
    ring.push(KIND_CONTROL, b"csl")
    ring.close()
    buf[88:96] = bytes(8)
    return bytes(buf[:DATA_OFF + REC_ALIGN])

def _seal_bits(): return F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL

def _sealed(fd):
    _require(fcntl, "E_SHM_PLATFORM_UNAVAILABLE", "fcntl unavailable")
    seals = fcntl.fcntl(fd, F_GET_SEALS)
    return (seals & ~F_SEAL_EXEC) == _seal_bits()

def _create(buf, d, key):
    return ShmRing.create(buf, data_len=d["data_len"], epoch_base=int(d["epoch_base"]),
                          descriptor=d, mac_key=key, role="producer")

def create_memfd_ring(*, mac_key=None, **options):
    """Return producer, borrowed fd and descriptor. Closing the producer closes the fd."""
    _require(fcntl and hasattr(os, "memfd_create"), "E_SHM_PLATFORM_UNAVAILABLE", "memfd unavailable")
    d = build_descriptor(mac_blake3=mac_key is not None, **options)
    size = DATA_OFF + d["data_len"]
    with ExitStack() as cleanup:
        flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        try: fd = os.memfd_create("csl-ring2", flags | MFD_NOEXEC_SEAL)
        except OSError as err:
            if err.errno != errno.EINVAL: raise
            fd = os.memfd_create("csl-ring2", flags)
        cleanup.callback(os.close, fd)
        os.ftruncate(fd, size)
        ring = _create(mmap.mmap(fd, size), d, mac_key)
        try: fcntl.fcntl(fd, F_ADD_SEALS, _seal_bits())
        except OSError as err:
            raise ShmRingError("E_SHM_UNSEALED", "cannot seal memfd") from err
        ring._resources = cleanup.pop_all()
    return ring, fd, d

def send_memfd_ring(sock, fd, descriptor):
    _require(hasattr(socket, "send_fds"), "E_SHM_PLATFORM_UNAVAILABLE", "fd passing unavailable")
    return socket.send_fds(sock, [text_of(validate_descriptor(descriptor)).encode()], [fd])

def recv_memfd_ring(sock, *, mac_key=None):
    _require(hasattr(socket, "recv_fds"), "E_SHM_PLATFORM_UNAVAILABLE", "fd passing unavailable")
    data, fds, flags, _ = socket.recv_fds(sock, 4096, 2, getattr(socket, "MSG_CMSG_CLOEXEC", 0))
    with ExitStack() as cleanup:
        for fd in fds: cleanup.callback(os.close, fd)
        _require(len(fds) == 1 and not flags & getattr(socket, "MSG_CTRUNC", 8), "E_SHM_FD_COUNT", "need one fd")
        _require(not flags & getattr(socket, "MSG_TRUNC", 32), "E_RING_DESCRIPTOR", "truncated descriptor")
        fd = fds[0]
        try: d = validate_descriptor(read_json_strict(data.decode()))
        except (EffectRefused, UnicodeError) as err:
            raise ShmRingError("E_RING_DESCRIPTOR", "invalid JSON") from err
        _require(d["transport"] == "memfd" and text_of(d).encode() == data, "E_RING_DESCRIPTOR", "memfd JCS")
        try: _require(_sealed(fd), "E_RING_UNSEALED_MEMFD", "wrong seals")
        except OSError as err:
            raise ShmRingError("E_RING_UNSEALED_MEMFD", "cannot query seals") from err
        st = os.fstat(fd)
        _require(stat.S_ISREG(st.st_mode) and st.st_size == DATA_OFF + d["data_len"], "E_SHM_SIZE", "memfd")
        try: buf = mmap.mmap(fd, st.st_size)
        except (ValueError, OSError) as err:
            raise ShmRingError("E_SHM_SIZE", "mmap size mismatch") from err
        ring = ShmRing.attach(buf, descriptor=d, mac_key=mac_key, seal_checker=lambda: _sealed(fd))
        ring._resources = cleanup.pop_all()
        return ring

def _load_win32_apis():
    _require(os.name == "nt" and hasattr(ctypes, "WinDLL"), "E_SHM_PLATFORM_UNAVAILABLE", "Win32 unavailable")
    from recursion_core.win32 import _api

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    nt = ctypes.WinDLL("ntdll", use_last_error=True)
    ptr, word, size_t = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t
    ref, size = ctypes.byref, ctypes.sizeof

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", word), ("sd", ptr), ("inherit", word)]

    class SectionBasicInformation(ctypes.Structure):
        _fields_ = [("base", ptr), ("attributes", word), ("maximum", ctypes.c_int64)]

    class MemoryInfo(ctypes.Structure):
        _fields_ = [("base", ptr), ("allocation", ptr), ("protect", word), ("region", size_t),
                    ("state", word), ("access", word), ("kind", word)]

    def bind(fn, result, *args):
        fn.argtypes, fn.restype = args, result
        return fn

    create = bind(kernel.CreateFileMappingW, ptr, ptr, ptr, word, word, word, ctypes.c_wchar_p)
    duplicate = bind(kernel.DuplicateHandle, word, ptr, ptr, ptr, ptr, word, word, word)
    query = bind(nt.NtQuerySection, ctypes.c_int32, ptr, word, ptr, size_t, ptr)
    view = bind(kernel.MapViewOfFile, ptr, ptr, word, word, word, size_t)
    unmap = bind(kernel.UnmapViewOfFile, word, ptr)
    inspect = bind(kernel.VirtualQuery, size_t, ptr, ptr, size_t)

    class Ops:
        close = staticmethod(_api._release)

        def create(self, name, n, lpac_sid):
            self.owner = _api.Api().current_user_sid()
            trustees = [self.owner]
            if lpac_sid is not None:
                _require(re.fullmatch(r"S-1-15-2-(?:[0-9]+-)*[0-9]+", lpac_sid), "E_SHM_DACL", "LPAC SID")
                trustees.append(lpac_sid)
            acl = "D:P" + "".join(f"(A;;0x7;;;{sid})" for sid in trustees)
            sd = _api._sddl_to_sd("O:" + self.owner + acl)
            try:
                self.acl = _api._sd_to_sddl(sd)
                sa = SecurityAttributes(size(SecurityAttributes), sd, 0)
                ctypes.set_last_error(0)
                handle = create(-1, ref(sa), 0x08000004, n >> 32, n & 0xFFFFFFFF, name)
                err = ctypes.get_last_error()
                _require(handle, "E_SHM_DACL", f"section creation failed ({err})")
                return handle, err
            finally: _api._kernel32.LocalFree(sd)

        def check_dacl(self, h):
            owner, sd = ptr(), ptr()
            err = _api._advapi32.GetSecurityInfo(h, 6, 5, ref(owner), None, None, None, ref(sd))
            if err: return False
            try: return _api._sid_string(owner) == self.owner and _api._sd_to_sddl(sd) == self.acl
            finally: _api._kernel32.LocalFree(sd)

        def duplicate(self, h, peer):
            dest = ptr()
            # SECTION_QUERY is required for the receiver's pre-map size check.
            _require(duplicate(-1, h, peer, ref(dest), 7, False, 0), "E_SHM_DACL", "duplicate")
            return dest.value

        def query(self, h):
            info = SectionBasicInformation()
            _require(query(h, 0, ref(info), size(info), None) == 0, "E_SHM_SIZE", "section query")
            return info.maximum, info.attributes

        def map(self, h, n):
            base = view(h, 6, 0, 0, n)
            _require(base, "E_SHM_SIZE", "map view")
            buf = ctypes.cast(base, ctypes.POINTER(ctypes.c_ubyte * n)).contents
            weakref.finalize(buf, unmap, base)
            return buf

        def virtual_query(self, buf):
            info = MemoryInfo()
            _require(inspect(ctypes.addressof(buf), ref(info), size(info)), "E_SHM_SIZE", "view query")
            return info.state, info.kind, info.region

    return Ops()

def _map_section(ops, handle, size):
    maximum, attributes = ops.query(handle)
    _require(maximum == size and not attributes & 0x01000000, "E_SHM_SIZE", "section size or image")
    buf = ops.map(handle, size)
    state, kind, region = ops.virtual_query(buf)
    _require(state == 0x1000 and kind == 0x40000 and region >= size, "E_SHM_SIZE", "mapped view")
    return buf

def create_win32_section(*, peer_process=-1, lpac_sid=None, mac_key=None, win32_ops=None, **options):
    """Return producer, peer-owned numeric handle and descriptor."""
    ops = win32_ops or _load_win32_apis()
    d = build_descriptor(transport="win32_section", mac_blake3=mac_key is not None, **options)
    size = DATA_OFF + d["data_len"]
    handle, err = ops.create("Local\\csl-ring2-" + d["section_name_nonce"], size, lpac_sid)
    try:
        _require(err != 183, "E_SHM_NAME_COLLISION", "section already exists")
        _require(ops.check_dacl(handle), "E_SHM_DACL", "section security mismatch")
        ring = _create(_map_section(ops, handle, size), d, mac_key)
        peer = ops.duplicate(handle, peer_process)
    except BaseException:
        ops.close(handle)
        raise
    ring._resources.callback(ops.close, handle)
    return ring, peer, d

def attach_win32_section(handle, descriptor, *, mac_key=None, win32_ops=None):
    """Consume a duplicated handle. The view keeps the section alive."""
    _require(type(handle) is int and handle > 0, "E_SHM_OPEN_BY_NAME", "numeric handle required")
    ops = win32_ops or _load_win32_apis()
    try:
        d = validate_descriptor(descriptor)
        _require(d["transport"] == "win32_section", "E_RING_DESCRIPTOR", "wrong transport")
        return ShmRing.attach(_map_section(ops, handle, DATA_OFF + d["data_len"]), descriptor=d, mac_key=mac_key)
    finally: ops.close(handle)
