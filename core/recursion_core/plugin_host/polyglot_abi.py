"""csl-plugin-host/1: the flat call contract, the CSLIPC01 ring frames and the capability allowlist.

A worker written in another language (Rust, Zig, Go, C, or a language whose functions declare their
effects statically) meets the host on three things. All three are defined here with the standard
library alone, and nothing here imports a module that exists on one operating system only: no
signal numbers, no memfd, no rlimits, no fcntl. The module imports and runs the same on Windows,
macOS and Linux.

1. The flat ABI. Two C structs that a native kernel and the host share, laid out for 64-bit
   little-endian hosts with natural alignment and no hidden padding. ``FLAT_LAYOUT`` gives the size,
   the alignment and every field offset of both; ``check_layout`` and ``check_layout_probe`` compare
   what a kernel reports with it, and ``host_layout`` reads what this interpreter's own C layout gives.
   No Python object, callback or interpreter symbol crosses this line: the caller owns both buffers.
2. CSLIPC01 frames. A queue in shared memory is one 40-byte header and N slots, each a 24-byte slot
   header and ``cap`` data bytes, all little-endian. Each endpoint keeps its own cursors and geometry
   and never takes an offset from the peer. A reader snapshots a slot's header once, checks epoch,
   sequence and length before it slices, copies the bytes out, and only then checks CRC32 on the copy,
   so the peer changing the shared bytes after the check changes nothing the reader returns.
   A frame is at most 1 MiB (``MAX_FRAME_BYTES``).
3. The allowlist. A worker declares the capabilities it needs and the failures it may report; the
   host grants capabilities and says which failures it handles. ``admit`` gives the worker exactly
   what it declared, and only when the host grants all of it; anything missing refuses the whole
   worker. Names in tier S0, the host's own (``host`` and its dotted names, and the safety marks in
   ``RESERVED_MARKS``), are refused in a declaration, in a grant and at use, whatever was granted.
   A declaration's canonical bytes are at most ``MAX_DECLARATION_BYTES`` (4096), the limit
   ``parse_declaration`` reads: building one, ``admit`` and ``encode_declaration`` all refuse a larger
   one, so every declaration accepted here can cross the wire and read back as itself.

What this module is not. It starts no process, maps no memory of its own and sets no limit. Starting
a worker, its kill path and its memory ceiling (a job object on Windows, rlimits and a process group
elsewhere) is the caller's work. A valid CRC shows damage, not authorship: a worker can always lie
about its result, so every result still needs the caller's own check of what it means.

Every check compares exact types (``type(x) is int``, ``type(x) is str``): a subclass of int or str
that answers comparisons or hashes as it likes is refused before it is compared, and so is ``True``
where a number is asked for.
"""

from __future__ import annotations

import ctypes
import json
import re
import struct
import sys
import threading
import zlib
from dataclasses import dataclass, field

CONTRACT = "csl-plugin-host/1"
MAGIC = b"CSLIPC01"
U64 = (1 << 64) - 1
MAX_FRAME_BYTES = 1 << 20
MAX_SLOTS = 8
# Queue header: magic, epoch, W (first unpublished sequence), R (first unconsumed sequence), N, cap.
HEADER = struct.Struct("<8sQQQII")
# Slot header: epoch, the slot's full sequence, payload length, CRC32 (zlib) of exactly that many bytes.
SLOT = struct.Struct("<QQII")
_U64 = struct.Struct("<Q")
_W_AT = 16
_R_AT = 24
MAX_DECLARATION_BYTES = 4096
MAX_NAMES = 64
MAX_NAME_CHARS = 64
_HOST_LAYOUT_LOCK = threading.Lock()
_HOST_LAYOUT_CACHE: tuple[int, ...] | None = None

# The one name the reader checks a copy through, so a test can watch the moment the check runs.
_crc32 = zlib.crc32


class Refused(Exception):
    """A refusal with a stable code (``.code``) and words for a person (``.detail``)."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _whole(value, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise Refused("bad_value", f"{what} must be an int from {low} to {high}")
    return value


def _shown(value) -> str:
    return ascii(value)[:80] if type(value) in (int, str, bytes) else f"a {type(value).__name__}"


# ---------------------------------------------------------------------------------------------
# 1. The flat ABI
# ---------------------------------------------------------------------------------------------

_WIDTH = {"u32": 4, "i32": 4, "u64": 8, "ptr": 8}
# csl_abi_v1_request and csl_abi_v1_response, fields in declaration order.
REQUEST_FIELDS = (
    ("abi_version", "u32"),
    ("reserved", "u32"),
    ("data", "ptr"),
    ("payload_len", "u64"),
    ("max_payload_bytes", "u64"),
)
RESPONSE_FIELDS = (
    ("data", "ptr"),
    ("max_out_len", "u64"),
    ("out_len", "u64"),
    ("status", "i32"),
    ("reserved", "u32"),
)
ABI_VERSION = 1
# What csl_abi_v1_layout(index) returns for the first index past the table.
LAYOUT_END = U64
# csl_abi_v1_status, by value.
STATUS = ("ok", "invalid", "version", "overflow", "too_large", "no_space")


def _lay_out(fields) -> tuple:
    offset = 0
    align = 1
    offsets = []
    for _, kind in fields:
        width = _WIDTH[kind]
        offset = (offset + width - 1) // width * width
        offsets.append(offset)
        offset += width
        align = max(align, width)
    size = (offset + align - 1) // align * align
    return (size, align, *offsets)


# Request size, alignment and its 5 offsets, then the same for the response: 14 numbers, the order
# in which a kernel's csl_abi_v1_layout(0..13) answers.
FLAT_LAYOUT = _lay_out(REQUEST_FIELDS) + _lay_out(RESPONSE_FIELDS)


def host_layout() -> tuple:
    """The 14 numbers this interpreter's C layout gives the two structs, read through ctypes."""
    global _HOST_LAYOUT_CACHE
    cached = _HOST_LAYOUT_CACHE
    if cached is not None:
        return cached
    with _HOST_LAYOUT_LOCK:
        if _HOST_LAYOUT_CACHE is None:
            kinds = {"u32": ctypes.c_uint32, "i32": ctypes.c_int32, "u64": ctypes.c_uint64, "ptr": ctypes.c_void_p}
            numbers: tuple = ()
            for fields in (REQUEST_FIELDS, RESPONSE_FIELDS):
                flat = type("Flat", (ctypes.Structure,), {"_fields_": [(name, kinds[kind]) for name, kind in fields]})
                numbers += (ctypes.sizeof(flat), ctypes.alignment(flat))
                numbers += tuple(getattr(flat, name).offset for name, _ in fields)
            _HOST_LAYOUT_CACHE = numbers
        return _HOST_LAYOUT_CACHE


def host_supported() -> bool:
    """Whether this host can speak the flat ABI: 64-bit pointers, little-endian, and the same layout."""
    return sys.byteorder == "little" and ctypes.sizeof(ctypes.c_void_p) == 8 and host_layout() == FLAT_LAYOUT


def check_layout(reported) -> tuple:
    """Return the reported layout when it is exactly FLAT_LAYOUT; refuse it otherwise."""
    if type(reported) not in (tuple, list):
        raise Refused("layout_mismatch", "a layout is a tuple or list of 14 ints")
    numbers = tuple(reported)
    if len(numbers) != len(FLAT_LAYOUT):
        raise Refused("layout_mismatch", f"a layout has {len(FLAT_LAYOUT)} numbers, not {len(numbers)}")
    for index, (want, got) in enumerate(zip(FLAT_LAYOUT, numbers)):
        if type(got) is not int or got != want:
            raise Refused("layout_mismatch", f"number {index} is {_shown(got)} where the contract has {want}")
    return numbers


def check_layout_probe(probe) -> tuple:
    """Ask a kernel's layout function for every index and the one past the end, and check the answers."""
    answers = []
    for index in range(len(FLAT_LAYOUT) + 1):
        value = probe(index)
        if type(value) is not int or not 0 <= value <= U64:
            raise Refused("layout_mismatch", f"the probe gave {_shown(value)} for index {index}")
        answers.append(value)
    if answers[-1] != LAYOUT_END:
        raise Refused("layout_mismatch", "the probe does not end its table where the contract ends it")
    return check_layout(answers[:-1])


def _byte_view(buffer, *, writable: bool) -> memoryview:
    try:
        view = memoryview(buffer)
    except (TypeError, ValueError):
        raise Refused("bad_buffer", "the buffer does not export bytes") from None
    if (view.ndim != 1 or view.itemsize != 1 or view.format != "B" or not view.c_contiguous
            or (writable and view.readonly)):
        view.release()
        raise Refused("bad_buffer", "the buffer must be one contiguous run of unsigned bytes"
                      + (" that can be written" if writable else ""))
    return view


def read_response(buffer, status, out_len, max_out_len) -> bytes:
    """Copy a kernel's answer out of the caller's response buffer once its scalars are checked."""
    _whole(status, -(1 << 31), (1 << 31) - 1, "status")
    if status != 0:
        name = STATUS[status] if 0 < status < len(STATUS) else f"unknown status {status}"
        raise Refused("kernel_status", f"the kernel answered {name}")
    _whole(max_out_len, 0, MAX_FRAME_BYTES, "max_out_len")
    _whole(out_len, 0, max_out_len, "out_len")
    view = _byte_view(buffer, writable=False)
    try:
        if view.nbytes < max_out_len:
            raise Refused("bad_buffer", "the response buffer is shorter than max_out_len")
        return bytes(view[:out_len])
    finally:
        view.release()


# ---------------------------------------------------------------------------------------------
# 2. CSLIPC01 ring frames
# ---------------------------------------------------------------------------------------------

# Refusals that come from what the peer wrote. Each one retires the endpoint: after it, nothing more
# is read or written there, and the caller starts a new epoch with a new worker and new memory.
PEER_FAULTS = frozenset({"bad_header", "bad_cursor", "stale_frame", "bad_length", "bad_crc"})


def queue_bytes(cap, slots) -> int:
    """The bytes one queue takes: 40 + slots * (24 + cap)."""
    _whole(cap, 1, MAX_FRAME_BYTES, "cap")
    _whole(slots, 1, MAX_SLOTS, "slots")
    return HEADER.size + slots * (SLOT.size + cap)


class Ring:
    """One endpoint of one queue: a producer (put, confirm) or a consumer (take).

    The queue occupies ``queue_bytes(cap, slots)`` bytes of ``buffer`` from ``offset``. The endpoint
    keeps a view of exactly those bytes, so no access can reach outside them, whatever a header says.
    One lock per endpoint orders its own callers; the two endpoints of a queue hand over by the
    caller's own notification (a pipe, a socket, an event), which carries only the frame count.
    """

    def __init__(self, buffer, offset=0, *, epoch, cap, slots, create=False) -> None:
        size = queue_bytes(cap, slots)
        _whole(epoch, 1, U64, "epoch")
        _whole(offset, 0, U64, "offset")
        if type(create) is not bool:
            raise Refused("bad_value", "create must be True or False")
        view = _byte_view(buffer, writable=True)
        try:
            if offset > view.nbytes - size:
                raise Refused("bad_buffer", "the queue does not fit in the buffer")
            self._view = view[offset:offset + size]
        finally:
            view.release()
        self.epoch, self.cap, self.slots = epoch, cap, slots
        self.write_seq = 0
        self.read_seq = 0
        self._lock = threading.Lock()
        self._retired = False
        try:
            if create:
                HEADER.pack_into(self._view, 0, MAGIC, epoch, 0, 0, slots, cap)
            self._guarded(self._expect, 0, 0)
        except BaseException:
            # A refused attach lets go of the caller's buffer before it raises, so the caller can
            # resize or release that memory at once (a refusal's traceback still holds this object).
            self._view.release()
            raise

    def _guarded(self, work, *args):
        with self._lock:
            if self._retired:
                raise Refused("retired", "this endpoint was retired; start a new epoch")
            try:
                return work(*args)
            except Refused as refusal:
                if refusal.code in PEER_FAULTS:
                    self._retired = True
                raise

    def _expect(self, w: int, r: int) -> None:
        magic, epoch, seen_w, seen_r, slots, cap = HEADER.unpack_from(self._view, 0)
        if magic != MAGIC or epoch != self.epoch or slots != self.slots or cap != self.cap:
            raise Refused("bad_header", "the queue header does not match this endpoint's epoch and geometry")
        if not 0 <= seen_w - seen_r <= self.slots or (seen_w, seen_r) != (w, r):
            raise Refused("bad_cursor", "the queue cursors are not where this endpoint left them")

    def _slot(self, seq: int) -> int:
        return HEADER.size + (seq % self.slots) * (SLOT.size + self.cap)

    def put(self, payload) -> int:
        """Publish one frame and return its sequence. Refuses a full queue; never overwrites a slot."""
        return self._guarded(self._put, payload)

    def _put(self, payload) -> int:
        if type(payload) is not bytes:
            raise Refused("bad_payload", "a frame is bytes")
        if len(payload) > self.cap:
            raise Refused("frame_too_large", f"{len(payload)} bytes is more than this queue's cap of {self.cap}")
        self._expect(self.write_seq, self.read_seq)
        if self.write_seq == U64:
            raise Refused("cursor_exhausted", "this queue's sequence is used up; start a new epoch")
        if self.write_seq - self.read_seq >= self.slots:
            raise Refused("full", "every slot holds a frame the peer has not consumed")
        seq = self.write_seq
        at = self._slot(seq)
        start = at + SLOT.size
        # Bytes first, then the slot header, then W: a reader that sees W sees the whole frame.
        self._view[start:start + len(payload)] = payload
        SLOT.pack_into(self._view, at, self.epoch, seq, len(payload), _crc32(payload))
        next_seq = seq + 1
        _U64.pack_into(self._view, _W_AT, next_seq)
        self.write_seq = next_seq
        return seq

    def confirm(self) -> None:
        """After the peer says it consumed every published frame: check that it did, and free the slots."""
        self._guarded(self._confirm)

    def _confirm(self) -> None:
        self._expect(self.write_seq, self.write_seq)
        self.read_seq = self.write_seq

    def take(self, count) -> tuple:
        """Read the ``count`` frames the peer says it published, as bytes copied out of shared memory."""
        return self._guarded(self._take, count)

    def _take(self, count) -> tuple:
        _whole(count, 1, self.slots, "count")
        if self.read_seq > U64 - count:
            raise Refused("cursor_exhausted", "this queue's sequence is used up; start a new epoch")
        expected_w = self.read_seq + count
        frames = tuple(self._take_one(expected_w) for _ in range(count))
        self.write_seq = expected_w
        return frames

    def _take_one(self, expected_w: int | None = None) -> bytes:
        self._expect(self.write_seq if expected_w is None else expected_w, self.read_seq)
        at = self._slot(self.read_seq)
        # One snapshot of the slot header; this endpoint's own geometry alone gives every offset.
        epoch, seq, length, checksum = SLOT.unpack_from(self._view, at)
        if epoch != self.epoch or seq != self.read_seq:
            raise Refused("stale_frame", "the slot holds a frame of another epoch or sequence")
        if length > self.cap:
            raise Refused("bad_length", "the slot claims more bytes than its cap")
        start = at + SLOT.size
        # Copy out first; the check and the caller see only this private copy.
        data = bytes(self._view[start:start + length])
        if len(data) != length or _crc32(data) != checksum:
            raise Refused("bad_crc", "the frame's bytes do not match its CRC32")
        next_seq = self.read_seq + 1
        _U64.pack_into(self._view, _R_AT, next_seq)
        self.read_seq = next_seq
        return data

    def release(self) -> None:
        """Retire the endpoint and let go of its view of the shared memory."""
        with self._lock:
            self._retired = True
            self._view.release()


# ---------------------------------------------------------------------------------------------
# 3. The capability allowlist
# ---------------------------------------------------------------------------------------------

_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){0,3}", re.ASCII)
# Tier S0, the host's own: its approvals, its safety marks and its view of the person. A worker never
# declares one and a host never grants one through this route.
RESERVED_SPACE = "host"
RESERVED_MARKS = frozenset({"approved", "air_gapped", "confined", "host_verified"})


def _name(value, what: str) -> str:
    if type(value) is not str:
        raise Refused("bad_name", f"{what} must be a str, not {_shown(value)}")
    if len(value) > MAX_NAME_CHARS or _NAME.fullmatch(value) is None:
        raise Refused("bad_name", f"{what} {_shown(value)} is not a lower case dotted name")
    return value


def _is_reserved_valid(name: str) -> bool:
    return name == RESERVED_SPACE or name.startswith(RESERVED_SPACE + ".") or name in RESERVED_MARKS


def is_reserved(name) -> bool:
    """Whether a name is in tier S0, the host's own."""
    _name(name, "name")
    return _is_reserved_valid(name)


def _names(values, what: str) -> frozenset:
    if type(values) not in (tuple, list, frozenset):
        raise Refused("bad_name", f"{what} must be a tuple, list or frozenset of names")
    if type(values) is frozenset:
        if len(values) > MAX_NAMES:
            raise Refused("bad_name", f"{what} holds more than {MAX_NAMES} names")
        for item in values:
            _name(item, what)
        return values
    items = tuple(values)  # one snapshot
    if len(items) > MAX_NAMES:
        raise Refused("bad_name", f"{what} holds more than {MAX_NAMES} names")
    checked = [_name(item, what) for item in items]
    if len(set(checked)) != len(checked):
        raise Refused("duplicate_name", f"{what} names one thing twice")
    return frozenset(checked)


def _no_reserved_validated(names: frozenset, code: str, what: str) -> None:
    reserved = sorted(name for name in names if _is_reserved_valid(name))
    if reserved:
        raise Refused(code, f"{what} names {', '.join(reserved)}, which only the host may hold")


def _instance_frozenset(obj: object, attr: str, code: str, what: str) -> frozenset:
    raw = vars(obj).get(attr, None)
    if type(raw) is not frozenset:
        raise Refused(code, f"{what} must be a frozenset of names")
    return raw


def _encode_validated(needs: frozenset, fails: frozenset) -> bytes:
    fails_part = ",".join(f'"{name}"' for name in sorted(fails)) if fails else ""
    needs_part = ",".join(f'"{name}"' for name in sorted(needs)) if needs else ""
    raw = f'{{"contract":"{CONTRACT}","fails":[{fails_part}],"needs":[{needs_part}]}}'.encode("ascii")
    if len(raw) > MAX_DECLARATION_BYTES:
        raise Refused("bad_declaration", f"a declaration is at most {MAX_DECLARATION_BYTES} bytes in its "
                      f"canonical form, and this one is {len(raw)}")
    return raw


@dataclass(frozen=True)
class Declaration:
    """What a worker says it needs (capabilities) and may report (failures): its static effect row."""

    needs: frozenset = field(default_factory=frozenset)
    fails: frozenset = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        needs = _names(self.needs, "needs")
        fails = _names(self.fails, "fails")
        _no_reserved_validated(needs, "reserved_capability", "the declaration")
        _encode_validated(needs, fails)
        object.__setattr__(self, "needs", needs)
        object.__setattr__(self, "fails", fails)


@dataclass(frozen=True)
class HostGrant:
    """What the host offers this worker: the capabilities it may hold and the failures the host handles."""

    capabilities: frozenset = field(default_factory=frozenset)
    failures: frozenset = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        caps = _names(self.capabilities, "capabilities")
        fails = _names(self.failures, "failures")
        _no_reserved_validated(caps, "reserved_in_grant", "the grant")
        object.__setattr__(self, "capabilities", caps)
        object.__setattr__(self, "failures", fails)


@dataclass(frozen=True)
class Admission:
    """What one worker may do: the intersection ``admit`` gave it. Every use is checked against it."""

    capabilities: frozenset = field(default_factory=frozenset)
    failures: frozenset = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        caps = _names(self.capabilities, "capabilities")
        fails = _names(self.failures, "failures")
        _no_reserved_validated(caps, "reserved_capability", "the admission")
        object.__setattr__(self, "capabilities", caps)
        object.__setattr__(self, "failures", fails)

    def check_use(self, name) -> str:
        """Refuse a capability this worker did not declare and get, and every name of tier S0."""
        _name(name, "capability")
        if _is_reserved_valid(name):
            raise Refused("reserved_capability", f"{name} is the host's own")
        caps = _instance_frozenset(self, "capabilities", "bad_value", "admission capabilities")
        _names(caps, "capabilities")
        _no_reserved_validated(caps, "reserved_capability", "the admission")
        if name not in caps:
            raise Refused("undeclared_capability", f"{name} was not declared and granted")
        return name

    def check_failure(self, name) -> str:
        """Refuse a failure this worker did not declare: the host treats that as a broken contract."""
        _name(name, "failure")
        fails = _instance_frozenset(self, "failures", "bad_value", "admission failures")
        _names(fails, "failures")
        if name not in fails:
            raise Refused("undeclared_failure", f"{name} is not in the worker's declared failures")
        return name


def admit(declaration, grant) -> Admission:
    """Give a worker exactly what it declared, and only if the host grants all of it."""
    if type(declaration) is not Declaration or type(grant) is not HostGrant:
        raise Refused("bad_value", "admit takes a Declaration and a HostGrant")
    raw_needs = _instance_frozenset(declaration, "needs", "bad_declaration", "declaration needs")
    raw_fails = _instance_frozenset(declaration, "fails", "bad_declaration", "declaration fails")
    raw_caps = _instance_frozenset(grant, "capabilities", "bad_value", "grant capabilities")
    raw_grant_fails = _instance_frozenset(grant, "failures", "bad_value", "grant failures")
    decl_needs = _names(raw_needs, "needs")
    decl_fails = _names(raw_fails, "fails")
    _no_reserved_validated(decl_needs, "reserved_capability", "the declaration")
    grant_caps = _names(raw_caps, "capabilities")
    grant_fails = _names(raw_grant_fails, "failures")
    _no_reserved_validated(grant_caps, "reserved_in_grant", "the grant")
    _encode_validated(decl_needs, decl_fails)
    missing = decl_needs - grant_caps
    if missing:
        raise Refused("not_granted", f"the host does not grant {', '.join(sorted(missing))}")
    unhandled = decl_fails - grant_fails
    if unhandled:
        raise Refused("failure_not_handled", f"the host does not handle {', '.join(sorted(unhandled))}")
    admission = object.__new__(Admission)
    object.__setattr__(admission, "capabilities", decl_needs)
    object.__setattr__(admission, "failures", decl_fails)
    return admission


def _canonical(declaration) -> bytes:
    # The wire form, refused when forged or longer than parse_declaration reads: every declaration
    # built, admitted or encoded can cross the wire and read back as itself.
    raw_needs = _instance_frozenset(declaration, "needs", "bad_declaration", "declaration needs")
    raw_fails = _instance_frozenset(declaration, "fails", "bad_declaration", "declaration fails")
    needs = _names(raw_needs, "needs")
    fails = _names(raw_fails, "fails")
    _no_reserved_validated(needs, "reserved_capability", "the declaration")
    return _encode_validated(needs, fails)


def encode_declaration(declaration) -> bytes:
    """The one canonical byte form of a declaration: sorted keys and names, no spaces, ASCII."""
    if type(declaration) is not Declaration:
        raise Refused("bad_value", "encode_declaration takes a Declaration")
    return _canonical(declaration)


def _pairs(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("a key is written twice")
    return dict(pairs)


def _no_constant(name):
    raise ValueError(f"{name} is not a JSON value")


def parse_declaration(raw) -> Declaration:
    """Read a worker's declaration from its canonical bytes; any other spelling is refused."""
    if type(raw) is not bytes:
        raise Refused("bad_declaration", "a declaration is bytes")
    if len(raw) > MAX_DECLARATION_BYTES:
        raise Refused("bad_declaration", f"a declaration is at most {MAX_DECLARATION_BYTES} bytes")
    if not raw.isascii():
        raise Refused("bad_declaration", "a declaration is ASCII")
    try:
        body = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs, parse_constant=_no_constant)
    except (ValueError, RecursionError) as error:
        raise Refused("bad_declaration", f"not one JSON object ({type(error).__name__})") from None
    if type(body) is not dict or set(body) != {"contract", "fails", "needs"}:
        raise Refused("bad_declaration", "a declaration holds exactly contract, fails and needs")
    if body["contract"] != CONTRACT:
        raise Refused("bad_contract", f"the declaration is for {_shown(body['contract'])}, not {CONTRACT}")
    if type(body["needs"]) is not list or type(body["fails"]) is not list:
        raise Refused("bad_declaration", "needs and fails are lists of names")
    declaration = Declaration(needs=body["needs"], fails=body["fails"])
    if encode_declaration(declaration) != raw:
        raise Refused("not_canonical", "the declaration is not in its one canonical byte form")
    return declaration


# ---------------------------------------------------------------------------------------------
# Vectors for implementations in other languages
# ---------------------------------------------------------------------------------------------

VECTOR_EPOCH = 0x0102030405060708
VECTOR_CAP = 16
VECTOR_SLOTS = 4
VECTOR_PAYLOADS = (b"", b"csl", bytes(range(16)))
VECTOR_DECLARATION = Declaration(needs=("clock.read", "log.write"), fails=("io_error",))


def vector_image() -> bytes:
    """A queue after the vector frames are put: a worker in another language reproduces it byte for byte."""
    buffer = bytearray(queue_bytes(VECTOR_CAP, VECTOR_SLOTS))
    ring = Ring(buffer, epoch=VECTOR_EPOCH, cap=VECTOR_CAP, slots=VECTOR_SLOTS, create=True)
    for payload in VECTOR_PAYLOADS:
        ring.put(payload)
    ring.release()
    return bytes(buffer)
