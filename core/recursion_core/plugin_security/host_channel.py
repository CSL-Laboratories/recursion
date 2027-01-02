"""The one channel between the daemon and a plugin host (``csl-plugin-host/1``).

The schema is ``schemas/plugin/v1/host.v1.json``: it names every message (``hello``, ``load``,
``call``, ``core``, ``result``, ``refusal``, ``bye``), holds the ONE append-only list of call names,
the reserved names and the refusal codes. This module is the code side of that schema: the names
below are the schema's, and a test holds them equal to it. Frames are those of
``control_transport/framing.py``, reused as they are: ``encode``/``decode`` here only wrap its
``encode_frame``/``decode_body``.

What this module settles (the host program uses this channel; the wall and broker handles are later work):

* ``check_message(message, receiver=...)``: a message is one object of a known type with exactly
  its required and permitted optional fields, sent by a side that may send it. Every field name is
  plain text (``str`` itself, as ``decode`` makes it): a field name of any other kind, a subclass of
  ``str`` too, is refused ``message_invalid`` before anything of the message is read. A field's value is compared with anything only
  once its type is held (an exact ``str`` before a text is compared), so no value's own code runs in a check
  and nothing it raises escapes ``receive``. A type the receiver does not know is refused
  ``message_unknown``; a reserved type ``message_reserved``; the channel stays up in both cases
  (the refusal is an answer, never a close).
* ``answer_call(message, handlers)``: the receiving side of a ``call``. A reserved name is refused
  ``call_reserved`` and an unknown one ``call_unknown`` before any handler is looked up, so nothing
  runs; a name on the list whose arguments are not exactly its own is refused ``call_args_invalid``.
  ``call`` and ``result`` are defined both ways: the daemon is to call a plugin's function by name,
  and a plugin's host calls a broker handle by name (every reserved call name is one of those, so a
  reserved name arriving at the daemon is refused ``call_reserved`` before any other check of it).
  What is true AT THIS HEAD: the daemon's end sends no call (``DaemonEnd`` has no call of its own);
  the daemon's own call of a plugin's function through this channel is later work, and until it is
  built ``daemon/plugins.py`` calls those functions in its own process.
* ``DaemonEnd``: the daemon's side of one channel, opened for ONE loaded plugin. The caller of every
  ``core`` message is that plugin, bound once from ``CoreService.client_for``; nothing in a message
  can name another, and a ``core`` message that tries is refused ``caller_forged`` before the core
  sees it. The bytes go to the core's one dispatcher unchanged; every ``csl-core/v0`` op stays the
  core's. ``DaemonEnd.load`` sends a load only for that plugin.
* ``HostEnd``: the host's side of one channel: it answers the daemon's calls and takes a ``result``
  only for an id it called.
* The order of a channel, held by both ends alike: a ``bye`` ends the channel at any time, also
  before the ``hello``; after a ``bye`` every later message is refused ``message_invalid``, and the end
  sends no message of its own any more (``HostEnd.call``, ``DaemonEnd.load`` and ``bye`` raise
  ``ValueError``); that holds for a section that begins after the ``bye`` is taken: a ``call`` or a ``load``
  that found the end open before it (on another thread, or with code that ran between its lines) still
  returns its frame, and the program above the end, which sends the frames, orders its own sends; what it
  still answers is that one refusal for each later message, never more than one, but for a refusal: a
  refusal that arrives after a ``bye`` (one of its own form; one out of form is answered as any message out
  of form) is dropped, ``receive`` returns ``None`` for it, so an end that took or sent a ``bye`` sends
  nothing more in answer to a refusal and two ended ends fall silent; a ``bye`` this end sends (``bye``, which returns its frame) ends the
  channel at this end as a ``bye`` it takes does, so a program that sent one and reads on hands nothing
  more to the core or to a plugin's function; a second ``hello`` is refused ``message_invalid``. These
  two ends make no other message wait for the ``hello``; whether a program above an end takes a message
  that comes before it is that program's own rule.
* Threads: one end may be used from several threads at once. What an end keeps (the next call id,
  the table of open calls, whether a ``hello`` or a ``bye`` came) is under ONE lock of that end, in
  ``call``, ``load``, ``receive``, ``answers`` and ``take_answer``, held only around those values. A message's type and id are read
  into plain values (an exact ``str``, an exact ``int`` or ``None``) before the lock is taken, and
  the message itself is only kept under it: no plugin function, no core request, no refusal's words
  and nothing a caller handed in runs while it is held (nothing of it is compared, hashed, formatted
  or iterated there), so a handler that calls on its own end never waits on it. What the interpreter itself may run between two lines (a
  trace or profile function, a signal handler, a finalizer) can still run inside an end; a
  request such code makes on the same end from that same thread is refused at once with
  ``ChannelReentered`` (code ``end_reentered``) and never waits: nothing is taken or sent, and the
  request the end was busy with goes on and gets its answer. Inside means: from the line where a section sets its
  mark (its first lines only read the mark and find none set; before that line nothing of the request is
  read, checked or changed, so a request made there is served as one that came first), before its message is
  checked, to after its lock is let go. Each end keeps a mark of its own
  for each thread (a ``threading.local``), read as the first thing a section does and set before its
  lock is taken; a request that finds the mark set is refused there, in every line of that span, checked
  or not: it is never checked (no base64 is decoded for it) and never served. A handler, a core request
  and a refusal's words run after the mark is cleared, so a handler that calls on its own end is served.
  The mark names the section that set it (its own frame) and holds only while that section still runs on
  this thread's stack: a mark left set by an exception that a trace or monitoring function raised where the
  section could not clear it (the line of a ``try:``, the first line of a ``finally``) refuses nothing, and
  the next request on that thread is served. The end's lock such an exception may leave held (one raised on
  the line of ``with self._lock:``) is not let go by this: the thread that holds it still enters, any other
  thread waits.
  A program above an end keeps the same rule for its own requests by asking the end first
  (``_is_inside``): the host program's relay of a core request refuses such a request with
  ``ChannelReentered`` before it sends anything.
* A refusal that ARRIVES is read as a refusal whatever its code (``_read_refusal``): its code is kept as
  it came and ``known`` says whether this release lists it; a refusal of ours is made only with a
  listed code, and ``refusal`` never writes a read one whose code is not listed.
* ``receive`` keeps the message it is handed, without a copy: the caller hands the message over and
  does not change it afterwards. ``decode`` makes a new object for every frame it reads.
* Frame size: a ``load`` frame (daemon to host only) may be as large as the daemon's largest package
  needs (``MAX_LOAD_FRAME_BYTES``, computed from the package sizes in ``limits.py``, which the
  daemon reads); every other
  frame, and every frame a host sends, is at most ``MAX_FRAME_BYTES`` (1 MiB). A package that does
  not fit is refused ``load_too_large`` on the daemon's side, never a frame error. A reader handed
  ``frame_limit("daemon")`` must pass every body it reads to ``decode``: only ``decode`` holds the 1 MiB
  rule for every type but ``load``, after the body is read; no reader of this release reads frames from
  a socket. The host's end holds a load to the package sizes too: a decoded manifest over
  ``MAX_MANIFEST_BYTES`` or a decoded file over ``MAX_ARTIFACT_BYTES`` is refused ``load_too_large`` by
  ``check_message`` at the host, with the very words the daemon's end uses.
* An answer no frame can carry is never made: ``answer_call`` answers a value whose result would pass
  ``MAX_FRAME_BYTES`` with ``call_failed``, and ``DaemonEnd.receive`` answers a core answer that would
  pass it with a refusal (``call_failed``), each saying it is too large to send.
* ``refusal`` reads the id of a message only when every field name of it is plain text; a message
  refused for its field names is not read at all, so no caller's code runs in a refusal at either end.
* Naming what a plugin handed back: ``call_failed`` names the type of a plugin's value or exception by the
  type's own name as the interpreter keeps it (``type.__name__``'s own slot), never through the class or its
  metaclass; where that name is empty or holds a character that is not printed (a line break, a control
  character), the words say "a value of an unnamed type". Nothing of a plugin's value or of its type is called
  to name it: no ``repr``, ``str`` or format of it, no attribute a class can define. A value is first copied into
  plain values (``str``, ``int``, ``float``, ``True``, ``False``, ``None``, ``list`` and ``dict`` with text keys),
  and only that copy is written as JSON, so the writer's own words about a value (a key named by its ``repr`` in
  a note, a float in its message) never run a plugin's code. What of a plugin's value can run while it is
  copied is a ``dict`` subclass's own code, and only this, inside the handler's guard: the lookup of its
  ``items`` attribute (a ``__getattribute__`` or ``__getattr__`` its class defines, or a descriptor that lookup
  finds) and the ``items`` it finds, once; then the ``__iter__`` of what ``items`` returns, once (where that
  defines no ``__iter__``, its ``__getitem__``, once for each pair and once more), and the ``__next__`` of the
  iterator that ``__iter__`` returns, at most once for each pair and once at the end; and, when the copy lets
  them go, the finalizer (``__del__``) of what ``items`` returned, of its iterator and of each pair, and the
  rest of the code (a ``finally``) of a generator ``items`` returned that the copy stops early, as when the
  writer let them go; a ``list`` or ``tuple`` subclass is read by the interpreter's own iterator of ``list`` or
  ``tuple`` (no ``__iter__``, ``__len__`` or ``__getitem__`` of it runs), a subclass of ``str``, ``int`` or
  ``float`` by its base type's own code, a pair that ``items`` yields by ``tuple``'s own code, and no
  ``__len__``, ``__length_hint__``, ``__contains__``, ``__bool__``, ``__eq__``, ``__hash__``, ``__repr__``,
  ``__str__`` or ``__format__`` of a value or of what its ``items`` returns runs. A value nested deeper than
  the writer follows is "a value nested too deep", the same words on every interpreter.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
import sys
import threading
from typing import Any, Callable, Mapping

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import MAX_FRAME_BYTES, decode_body, encode_frame

from ._host_channel_copy import passes as _passes, too_deep as _too_deep
from .limits import ARTIFACT, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES
from .protocol import HOST

__all__ = [
    "CALL_NAMES", "CHANNEL", "INVENTORY", "MAX_FRAME_BYTES", "MAX_LOAD_FRAME_BYTES", "MESSAGE_TYPES",
    "RESERVED_CALL_NAMES", "RESERVED_DAEMON_CALL_NAMES", "RESERVED_EVENT_TYPES", "RESERVED_MESSAGE_TYPES", "RESERVED_RUN_ORIGINS", "RESERVED_TEXT", "REFUSAL_CODES",
    "ChannelReentered", "ChannelRefusal", "DaemonEnd", "HostEnd", "answer_call", "check_call", "check_message", "decode", "encode",
    "frame_limit", "refusal",
]

CHANNEL = "csl-plugin-host/1"
RESERVED_TEXT = "reserved; not available in this release"

# type -> (the sides that may send it, its required fields). host.v1.json x-message-types.
MESSAGE_TYPES: dict[str, tuple[frozenset, frozenset]] = {
    "hello": (frozenset({"daemon", "host"}), frozenset({"type", "channel"})),
    "load": (frozenset({"daemon"}), frozenset({"type", "plugin_id", "manifest_b64", "files"})),
    "call": (frozenset({"daemon", "host"}), frozenset({"type", "id", "name", "args"})),
    "core": (frozenset({"daemon", "host"}), frozenset({"type", "id", "bytes_b64"})),
    "result": (frozenset({"daemon", "host"}), frozenset({"type", "id", "value"})),
    "refusal": (frozenset({"daemon", "host"}), frozenset({"type", "id", "code", "detail"})),
    "bye": (frozenset({"daemon", "host"}), frozenset({"type", "reason"})),
}
# (message type, sender) -> fields that sender may add. host.v1.json x-message-types.optional_from.
OPTIONAL_MESSAGE_FIELDS = {("hello", "daemon"): frozenset({"gil_check"}), ("hello", "host"): frozenset({"wall"})}
# The fields a daemon may add to a load (host.v1.json x-message-types.load.optional_from), kept apart from the hello
# table above: a load with an id is answered with one result or one refusal that carries that id, and a load without
# one is answered as at draft 10.
LOAD_OPTIONAL_FIELDS = frozenset({"id"})

# The ONE append-only list of call names, each with the arguments it takes, in order. host.v1.json
# x-call-names. A later surface kind is a new name here, never a new message type.
CALL_NAMES: dict[str, tuple[str, ...]] = {
    "registry": (),
    "operator": ("command",),
    "surfaces": (),
    "surface": ("kind", "name"),
}
# Reserved names (host.v1.json x-reserved): answered as reserved, never built here. When built, each
# reserved call name is sent by a plugin's host to the daemon.
RESERVED_CALL_NAMES = ("run.request", "computer.open", "computer.act", "computer.observe", "computer.close",
                       "net.request", "net.connect", "run.input", "unit.stop", "event.append", "engine.register",
                       "routine.propose", "occurrence.report", "process.start", "process.run", "levers.read",
                       "levers.move", "levers.propose", "levers.propose_rule", "prefs.put", "prefs.get")
# Reserved names the daemon is to send a plugin's host (host.v1.json x-reserved.daemon_call_names), apart from
# the list above: refused as reserved at the host, never built here; at the daemon each is a name it does not know.
RESERVED_DAEMON_CALL_NAMES = ("computer.snapshot", "computer.perform", "run.ended", "admission.check", "run.brief")
RESERVED_MESSAGE_TYPES = ("event", "guard", "surface.update")
# Every held call name, whichever side is to send it: no plugin's functions may offer one (HostEnd).
_HELD_CALL_NAMES = frozenset(RESERVED_CALL_NAMES + RESERVED_DAEMON_CALL_NAMES)
RESERVED_RUN_ORIGINS = ("trigger", "agent", "packet")
# Event types held by name (host.v1.json x-reserved.event_types): no message on this channel carries an event
# type yet, so their refusal is placed when one does.
RESERVED_EVENT_TYPES = ("levers.changed",)
# Every function daemon/plugins.py calls on a plugin today, in the daemon's own process -> the message that
# is to carry it once the daemon calls through this channel, and its call name. host.v1.json x-inventory.
# At this head no end here sends these calls: the daemon's own call through the channel is later work.
INVENTORY: dict[str, tuple[str, str | None]] = {
    "registry": ("call", "registry"),
    "operator": ("call", "operator"),
    "bind_core": ("core", None),
    "surfaces": ("call", "surfaces"),
    "surface": ("call", "surface"),
}
REFUSAL_CODES = ("message_invalid", "message_unknown", "message_reserved", "message_wrong_side", "caller_forged",
                 "call_unknown", "call_reserved", "call_args_invalid", "call_not_offered", "call_failed",
                 "host_gil_enabled", "host_start_refused", "plugin_wall_unproven", "core_unavailable",
                 "load_too_large")
# The detail of a core_unavailable refusal: the daemon has no core boundary, so no core request reaches a core.
CORE_UNAVAILABLE_DETAIL = ("this daemon has no core boundary (its breaker store could not be opened), so no core "
                           "request of a plugin reaches a core")
# The detail of a host_gil_enabled refusal: whether the load or call it answers ran in this host (host.v1.json
# x-refusal-codes). "ran": it ran and the GIL was read as enabled after it, so its effects are not known to the host and
# its result is withheld; the daemon never sends such work again by itself. "not_run": that load or call was refused
# before the host entered the plugin's code for it; the daemon does not send it again by itself either.
GIL_WORK_RAN, GIL_WORK_NOT_RUN = "ran", "not_run"

SIDES = ("daemon", "host")
MAX_ID = 2 ** 53 - 1
_TYPE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")
_CALL_NAME = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")
_ARG_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_PLUGIN_ID = re.compile(r"[a-z][a-z0-9_.-]{1,63}")
_PLUGIN_ID_MAX = 64
_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")
# Fields a core message might use to name a caller. None is ever read: naming one is a forgery.
_CALLER_FIELDS = frozenset({"caller", "plugin_id", "principal", "plugin", "owner"})
# The words a person reads when the channel's order stops something (module header).
_ENDED = "the channel ended with a bye: no message after it is taken; open a new channel to go on"
_ENDED_SEND = "the channel ended with a bye: nothing more is sent on it; open a new channel to go on"
_SECOND_HELLO = "hello: this channel's hello came already; each side sends one hello, first"
_KEYS = ("a message's field names are plain text, as the keys of a JSON object are; this message has a field name "
         "of another kind (a subclass of text is another kind), so nothing of it is read. Build the message with "
         "plain str keys, as decode does.")
_IDS_USED = (f"every call id up to {MAX_ID} is used on this channel, so no call is made; "
             "open a new channel to call again")
_REENTERED = ("this end of the channel was entered again by the thread that is inside it already: a trace or "
              "profile function, a signal handler or a finalizer ran while this thread was inside the end and made a "
              "request on it. The request is refused at once and nothing was taken or sent; the request the end was busy "
              "with goes on. Make this request after that code has returned; another thread may make it instead, but do "
              "not wait for its answer from inside that code, because the end stays held until that code returns.")
_SYSTEM_EXIT = ("SystemExit: the plugin's function tried to end the host process; the call is refused and the "
                "host goes on. A plugin's function returns a value or raises an exception; it never ends the process.")


def _b64_len(size: int) -> int:
    return 4 * ((size + 2) // 3)


# The largest load frame the daemon can need: its largest manifest and its largest package file
# (limits.py, the sizes daemon/plugins.py reads) as base64, plus the load's envelope around them with the longest plugin id.
# Computed from those constants, never a second number; no load comes in parts in this release.
_LOAD_ENVELOPE = len(json.dumps({"type": "load", "plugin_id": "", "manifest_b64": "", "files": {ARTIFACT: ""}},
                                separators=(",", ":")).encode("utf-8")) + _PLUGIN_ID_MAX
MAX_LOAD_FRAME_BYTES = _b64_len(MAX_MANIFEST_BYTES) + _b64_len(MAX_ARTIFACT_BYTES) + _LOAD_ENVELOPE


class ChannelRefusal(Exception):
    """A typed refusal on the channel: ``code`` is one of ``REFUSAL_CODES``.

    A refusal of ours is made only with a code on that list: any other code is a ``ValueError`` here, so
    no end sends a word the schema does not define. A refusal that ARRIVES with a code not on the list is
    still read as a refusal (``check_message`` holds only the code's form): a newer peer may know a newer
    code, and the list is append-only: ``_read_refusal`` makes that refusal, keeps its code and sets ``known``
    to whether this release lists it. ``known`` is True for every refusal made here.
    """

    known = True

    def __init__(self, code: str, detail: str = "") -> None:
        if type(code) is not str or code not in REFUSAL_CODES:
            raise ValueError(f"{code!r} is not a refusal code of {CHANNEL}: a refusal is made only with one of "
                             "REFUSAL_CODES (host.v1.json x-refusal-codes)")
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


def _read_refusal(message: dict) -> ChannelRefusal:
    """The refusal an ARRIVING ``refusal`` message holds, already checked by ``check_message``, as a
    ``ChannelRefusal``: its code kept as it came (only its form was checked), without the list check, and
    ``known`` set to whether this release lists the code. Only for a message that arrived: a refusal of ours
    is made with ``ChannelRefusal`` and its listed code."""
    code, detail = message["code"], message["detail"]
    exc = ChannelRefusal.__new__(ChannelRefusal)
    Exception.__init__(exc, f"{code}: {detail}" if detail else code)
    exc.code, exc.detail, exc.known = code, detail, code in REFUSAL_CODES
    return exc


class ChannelReentered(RuntimeError):
    """A request on an end from the thread that is inside that end already, refused at once (module header).

    ``code`` is ``end_reentered``. It is never a message on the channel and is not one of ``REFUSAL_CODES``:
    nothing is taken and nothing is sent, so the peer never learns of it; the request the end was busy with
    goes on and gets its answer. It is raised by ``call``, ``load`` and ``receive`` alike, and by a program
    above an end for a request of its own made from inside another on the same thread (the host program's
    relay of a core request), with the words of that case.
    """

    code = "end_reentered"

    def __init__(self, detail: str = _REENTERED) -> None:
        super().__init__(f"{self.code}: {detail}")
        self.detail = detail


def frame_limit(sender: str) -> int:
    """The largest frame body a receiver reads from ``sender``: ``MAX_LOAD_FRAME_BYTES`` from the daemon
    (only a load may use it), ``MAX_FRAME_BYTES`` (1 MiB) from a host.

    A reader handed this limit must pass every body it reads to ``decode``: ``decode`` holds 1 MiB for every
    type but ``load`` once the body is read, and this limit alone would let any message of the daemon reach
    the load's size. No reader of this release reads frames from a socket; a later one keeps this rule."""
    if sender not in SIDES:
        raise ValueError("sender must be 'daemon' or 'host'")
    return MAX_LOAD_FRAME_BYTES if sender == "daemon" else MAX_FRAME_BYTES


def encode(message: Mapping[str, Any]) -> bytes:
    """One message as one frame of ``control_transport/framing.py``.

    A ``load`` may fill ``MAX_LOAD_FRAME_BYTES``; one that still does not fit is ``load_too_large``, never
    a frame error. Every other message keeps the frame limit of 1 MiB.
    """
    message = dict(message)
    if message.get("type") != "load":
        return encode_frame(message)
    try:
        return encode_frame(message, max_bytes=MAX_LOAD_FRAME_BYTES)
    except FrameError as exc:
        if str(exc) != "frame_too_large":
            raise
        raise ChannelRefusal("load_too_large", f"a load frame holds at most {MAX_LOAD_FRAME_BYTES} bytes") from None


def decode(body: bytes, *, sender: str | None = None) -> dict[str, Any]:
    """One frame body as a message object; a body that is not one JSON object is ``message_invalid``.

    A body above 1 MiB is ``message_invalid`` unless it came from the daemon (``sender="daemon"``), holds a
    ``load`` and is within ``MAX_LOAD_FRAME_BYTES``.
    """
    if sender is not None and sender not in SIDES:
        raise ValueError("sender must be 'daemon' or 'host'")
    if len(body) > (MAX_LOAD_FRAME_BYTES if sender == "daemon" else MAX_FRAME_BYTES):
        raise ChannelRefusal("message_invalid", "frame_too_large")
    try:
        message = decode_body(body)
    except FrameError as exc:
        raise ChannelRefusal("message_invalid", str(exc)) from None
    if len(body) > MAX_FRAME_BYTES and message.get("type") != "load":
        raise ChannelRefusal("message_invalid", "frame_too_large: only a load may pass 1 MiB")
    return message


def _is_id(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_ID


def _is_bytes(value: object) -> bool:
    if type(value) is not str:
        return False
    try:
        base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return False
    return len(value) % 4 == 0


def _manifest_too_large(size: int) -> ChannelRefusal:
    return ChannelRefusal("load_too_large", f"the manifest holds {size} bytes; a manifest holds at most "
                          f"{MAX_MANIFEST_BYTES} (MAX_MANIFEST_BYTES), so no load is sent and none that holds more "
                          "is taken")


def _file_too_large(path: object, size: int) -> ChannelRefusal:
    return ChannelRefusal("load_too_large", f"the file {str(path)[:512]!r} holds {size} bytes; a package file holds "
                          f"at most {MAX_ARTIFACT_BYTES} (MAX_ARTIFACT_BYTES), so no load is sent and none that holds "
                          "more is taken")


def _decoded_size(text: str) -> int:
    """The number of bytes a checked base64 text stands for, read from its length and padding alone."""
    return len(text) // 4 * 3 - (2 if text.endswith("==") else 1 if text.endswith("=") else 0)


def _check_fields(kind: str, message: dict) -> None:
    """The forms of each field of a message of a known type (host.v1.json $defs)."""
    def bad(field: str) -> ChannelRefusal:
        return ChannelRefusal("message_invalid", f"{kind}: {field}")

    if kind == "hello":
        if type(message["channel"]) is not str or message["channel"] != CHANNEL:  # the type first: no value's code runs
            raise bad("channel")
        if "gil_check" in message and (type(message["gil_check"]) is not str or message["gil_check"] not in ("on", "off")):
            raise bad("gil_check")
        if "wall" in message and type(message["wall"]) is not dict:
            raise bad("wall")
    elif kind == "load":
        if "id" in message and not _is_id(message["id"]):
            raise bad("id")
        plugin_id = message["plugin_id"]
        if type(plugin_id) is not str or not _PLUGIN_ID.fullmatch(plugin_id) or plugin_id == HOST:
            raise bad("plugin_id")
        if not _is_bytes(message["manifest_b64"]):
            raise bad("manifest_b64")
        files = message["files"]
        if (type(files) is not dict or not files or len(files) > 4096
                or not all(type(p) is str and len(p) <= 512 and _PATH.fullmatch(p) and _is_bytes(b)
                           for p, b in files.items())):
            raise bad("files")
        # The package sizes, held here at the host as DaemonEnd.load holds them before it sends.
        size = _decoded_size(message["manifest_b64"])
        if size > MAX_MANIFEST_BYTES:
            raise _manifest_too_large(size)
        for path, data in files.items():
            size = _decoded_size(data)
            if size > MAX_ARTIFACT_BYTES:
                raise _file_too_large(path, size)
    elif kind == "call":
        if not _is_id(message["id"]):
            raise bad("id")
        name = message["name"]
        if type(name) is not str or len(name) > 64 or not _CALL_NAME.fullmatch(name):
            raise bad("name")
        args = message["args"]
        if type(args) is not dict or len(args) > 16 or not all(type(k) is str and _ARG_NAME.fullmatch(k) for k in args):
            raise bad("args")
    elif kind == "core":
        if not _is_id(message["id"]):
            raise bad("id")
        if not _is_bytes(message["bytes_b64"]):
            raise bad("bytes_b64")
    elif kind == "result":
        if not _is_id(message["id"]):
            raise bad("id")
    elif kind == "refusal":
        if not (message["id"] is None or _is_id(message["id"])):
            raise bad("id")
        if type(message["code"]) is not str or not _CODE.fullmatch(message["code"]):
            raise bad("code")
        if type(message["detail"]) is not str or len(message["detail"]) > 1000:
            raise bad("detail")
    elif kind == "bye":
        if type(message["reason"]) is not str or len(message["reason"]) > 200:
            raise bad("reason")


def check_message(message: object, *, receiver: str) -> dict:
    """``message`` as received by ``receiver`` (``"daemon"`` or ``"host"``), or ``ChannelRefusal``.

    Order: an object whose field names are all plain text (``str`` itself) with a type; a reserved type (``message_reserved``); a type nobody defined
    (``message_unknown``); at the daemon, a call whose name is reserved (``call_reserved``, before any
    other check of that name), and at the host the same for a reserved name the daemon is to send; a type this receiver's peer never sends (``message_wrong_side``); then
    its required and permitted optional fields, a core message that names a caller (``caller_forged``) first among them,
    and their forms (``message_invalid``). The caller may answer every refusal with ``refusal``
    and keep the channel up.
    """
    if receiver not in SIDES:
        raise ValueError("receiver must be 'daemon' or 'host'")
    if type(message) is not dict:
        raise ChannelRefusal("message_invalid", "not one object with a message type")
    for key in message:  # a plain loop: about 100 ns less per message than all() over a generator
        if type(key) is not str:
            raise ChannelRefusal("message_invalid", _KEYS)
    if type(message.get("type")) is not str or not _TYPE.fullmatch(message["type"]):
        raise ChannelRefusal("message_invalid", "not one object with a message type")
    kind = message["type"]
    if kind in RESERVED_MESSAGE_TYPES:
        raise ChannelRefusal("message_reserved", f"{kind}: {RESERVED_TEXT}")
    if kind not in MESSAGE_TYPES:
        raise ChannelRefusal("message_unknown", kind)
    if (kind == "call" and receiver == "daemon" and type(message.get("name")) is str
            and message["name"] in RESERVED_CALL_NAMES):  # the type first: no value's own comparison runs
        raise ChannelRefusal("call_reserved", f"{message['name']}: {RESERVED_TEXT}")
    if (kind == "call" and receiver == "host" and type(message.get("name")) is str
            and message["name"] in RESERVED_DAEMON_CALL_NAMES):  # the same at the host, for the daemon's names
        raise ChannelRefusal("call_reserved", f"{message['name']}: {RESERVED_TEXT}")
    senders, fields = MESSAGE_TYPES[kind]
    sender = "host" if receiver == "daemon" else "daemon"
    if sender not in senders:
        raise ChannelRefusal("message_wrong_side", f"{kind} is never sent by the {sender}")
    if kind == "core" and set(message) & _CALLER_FIELDS:
        raise ChannelRefusal("caller_forged", "the caller is set from the channel, never from a message")
    optional = OPTIONAL_MESSAGE_FIELDS.get((kind, sender), frozenset())
    if kind == "load":  # only the daemon sends a load: the wrong side is refused above
        optional = optional | LOAD_OPTIONAL_FIELDS
    if not fields <= message.keys() <= (fields | optional):
        detail = f"{kind}: fields must be {', '.join(sorted(fields))}"
        if optional:
            detail += f" (optional: {', '.join(sorted(optional))})"
        raise ChannelRefusal("message_invalid", detail)
    _check_fields(kind, message)
    return message


def _id_of(message: object) -> int | None:
    """The message's id as a plain value, or None. A message with a field name that is not plain text (``str``
    itself) is not read at all: its keys' own code (a comparison, a hash) never runs here."""
    if type(message) is not dict:
        return None
    for key in message:  # each type read only: nothing of a key runs
        if type(key) is not str:
            return None
    value = message.get("id")  # only exact str keys are compared, by str itself
    return value if _is_id(value) else None


def refusal(message: object, exc: ChannelRefusal) -> dict:
    """The ``refusal`` message answering ``message``: its id when it had a readable one, else null. A message
    refused for its field names has no readable id: nothing of it is read, and no caller's code runs here.

    Only with a listed code: a refusal read from a peer whose code this release does not list
    (``known`` False) is ``ValueError`` here, so no end sends on a word the schema does not define."""
    if not exc.known:
        raise ValueError(f"{exc.code!r} is not a refusal code of {CHANNEL}: a refusal read from the peer with "
                         "a code this release does not list is not sent on; a refusal is made only with one of "
                         "REFUSAL_CODES (host.v1.json x-refusal-codes)")
    return {"type": "refusal", "id": _id_of(message), "code": exc.code, "detail": exc.detail[:1000]}


# The type's own name as the interpreter keeps it (the descriptor of ``type.__name__`` itself), and an exception's
# own arguments (that of ``BaseException.args``): reading either runs no code of a class or of its metaclass.
_SLOT_NAME = type.__dict__["__name__"].__get__
_ARGS = BaseException.__dict__["args"].__get__
_UNNAMED = "a value of an unnamed type"
_KEY_NOT_TEXT = "dict (a key that is not text, a number, true, false or null)"
_HOLDS_ITSELF = "a value that holds itself"
_NOT_FINITE = "float (NaN or infinity)"
_NESTED = "a value nested too deep"
_OVERSIZE = "a value larger than a frame holds"  # _as_json's answer, told from any other by identity
_OPEN = object()  # both copies' mark for a container whose copy is still being made


def _type_name(kind: type) -> str:
    """The name of the type ``kind`` for a person's words: the type's own name as the interpreter keeps it, never
    read through the class or its metaclass (no ``__name__`` a metaclass defines runs, nor any other code of the
    class). A name set as a subclass of text is read as its text by ``str`` itself. A name that is empty or holds a
    character that is not printed (a line break, a control character) is not shown: the words are then
    ``a value of an unnamed type``."""
    name = _SLOT_NAME(kind)
    if type(name) is not str:
        name = str.__str__(name)
    return name if name and name.isprintable() else _UNNAMED


def _int_too_long() -> str:
    return (f"int (more than {sys.get_int_max_str_digits()} digits, the most this interpreter writes as text; "
            "send it as text of your own making)")


def _plain_key(key: object) -> tuple[str | None, str | None]:
    """A dict key as the JSON writer writes it, as exact text: ``(None, text)``, or ``(what cannot be written,
    None)``. Each kind is read by its own type's code (``str``, ``int``, ``float``), never by the key's."""
    kind = type(key)
    if kind is str:
        return None, key
    if key is True or key is False or key is None:
        return None, "true" if key is True else "false" if key is False else "null"
    if issubclass(kind, str):
        return None, str.__str__(key)
    if issubclass(kind, float):
        number = float.__float__(key)
        return (None, float.__repr__(number)) if math.isfinite(number) else (_NOT_FINITE, None)
    if issubclass(kind, int):
        try:
            return None, int.__repr__(int.__int__(key))
        except ValueError:
            return _int_too_long(), None
    return _KEY_NOT_TEXT, None


def _plain_copy(value: object) -> tuple[str | None, object]:
    """``value`` copied into plain values as the JSON writer would read it: ``(None, the copy)``, or ``(the name of
    what cannot be written, None)``. Text, numbers, ``True``, ``False`` and ``None`` are copied by their own types'
    code (a subclass of ``str``, ``int`` or ``float`` becomes the plain value it holds); a ``list`` or ``tuple``, a
    subclass too, becomes a ``list``, read by the interpreter's own iterator of ``list`` or ``tuple`` as the writer
    reads it (no method of the subclass runs), and a ``dict`` a ``dict`` with text keys (as the writer writes
    them). The code of the value that can run is a ``dict`` subclass's own: the lookup of its ``items`` and the
    ``items`` found, once for each such container, then ``iter`` and ``next`` on what that returns (its
    ``__iter__``, or its ``__getitem__`` where it has no ``__iter__``, and its iterator's ``__next__``), never a
    length of it (no ``list()`` of a plugin's object: that asks its ``__len__`` first); and, when the copy lets
    them go, the finalizer (``__del__``) of what ``items`` returned, of its iterator and of each pair, and the rest
    of the code (a ``finally``) of a generator ``items`` returned that the copy stops early, as when the writer let
    them go; what ``items`` and the iteration of what it returns raise passes to the caller (``answer_call`` runs
    this inside the handler's guard, module header; a message an end sends lets it pass before anything of the end
    is kept, ``_frame_of``). A value of another type is named by ``_type_name``; a container that holds
    itself is named so. The walk keeps its own stack, so a value nested deep is copied whole and left to the
    writer, which names its depth."""
    keep: list[object] = []  # every container met stays alive while its id is a key below
    done: dict[int, object] = {}
    path: set[int] = set()
    stack: list[list[Any]] = []

    def plain(item: object) -> tuple[str | None, object]:
        kind = type(item)
        if item is None or kind is bool or kind is str or kind is int or kind is float:
            return None, item
        if issubclass(kind, str):
            return None, str.__str__(item)
        if issubclass(kind, int):
            return None, int.__int__(item)
        if issubclass(kind, float):
            return None, float.__float__(item)
        mapping = issubclass(kind, dict)
        if not mapping and not issubclass(kind, (list, tuple)):
            return _type_name(kind), None
        if id(item) in done:
            return None, done[id(item)]
        if id(item) in path:
            return _HOLDS_ITSELF, None
        keep.append(item)
        path.add(id(item))
        if mapping:
            pairs = dict.items(item) if kind is dict else item.items()
            stack.append([item, {}, iter(pairs), True, None])
        else:
            stack.append([item, [], (list.__iter__ if issubclass(kind, list) else tuple.__iter__)(item), False, None])
        return None, _OPEN

    problem, top = plain(value)
    if problem is not None or top is not _OPEN:
        return problem, top
    while True:
        frame = stack[-1]
        entered = False
        while True:
            try:
                item = next(frame[2])
            except StopIteration:
                break
            key = None
            if frame[3]:
                if not issubclass(type(item), tuple) or tuple.__len__(item) != 2:
                    raise ValueError("items must return 2-tuples")
                problem, key = _plain_key(tuple.__getitem__(item, 0))
                child = None
                if problem is None:
                    problem, child = plain(tuple.__getitem__(item, 1))
            else:
                problem, child = plain(item)
            if problem is not None:
                return problem, None
            if child is _OPEN:
                frame[4] = key
                entered = True
                break
            if frame[3]:
                frame[1][key] = child
            else:
                frame[1].append(child)
        if entered:
            continue
        stack.pop()
        path.discard(id(frame[0]))
        done[id(frame[0])] = frame[1]
        if not stack:
            return None, frame[1]
        parent = stack[-1]
        if parent[3]:
            parent[1][parent[4]] = frame[1]
        else:
            parent[1].append(frame[1])


_EXACT_DEPTH = 256  # the nesting _exact_copy takes; a deeper value is left to _plain_copy, which keeps its own stack


class _NotExact(Exception):
    """``_exact_copy`` met a value it does not copy itself; ``_plain_copy`` copies the whole value instead."""


def _exact_copy(value: object, depth: int = 0, seen: dict[int, object] | None = None,
                keep: list[object] | None = None) -> object:
    """The copy ``_plain_copy`` makes, for a value built only of exact ``dict`` (every key an exact ``str``),
    ``list``, ``tuple``, ``str``, ``int``, ``float``, ``bool`` and ``None``, nested at most ``_EXACT_DEPTH`` deep.
    Anything else raises ``_NotExact`` before any code of it runs: a subclass, another key or type, a cycle, or
    deeper nesting. Types are compared by identity only, so no code of a class or of its metaclass runs. Shared
    containers are memoized by identity (matching ``_plain_copy``) while kept alive for the call, so a shared DAG
    copies each distinct container once instead of expanding exponentially."""
    kind = type(value)
    if kind is dict or kind is list or kind is tuple:
        if depth >= _EXACT_DEPTH:
            raise _NotExact
        vid = id(value)
        if seen is None:
            seen, keep = {}, []
        elif vid in seen:
            if seen[vid] is _OPEN:
                raise _NotExact
            return seen[vid]
        keep.append(value)
        seen[vid] = _OPEN
        if kind is dict:
            copy = {}
            for key, item in dict.items(value):
                if type(key) is not str:
                    raise _NotExact
                copy[key] = (item if (held := type(item)) is str or held is int or held is float or held is bool
                             or item is None else _exact_copy(item, depth + 1, seen, keep))
        else:
            copy = [item if (held := type(item)) is str or held is int or held is float or held is bool or item is None
                    else _exact_copy(item, depth + 1, seen, keep) for item in value]
        seen[vid] = copy
        return copy
    if kind is str or kind is int or kind is float or kind is bool or value is None:
        return value
    raise _NotExact


def _encoder_fault(exc: BaseException) -> str | None:
    """The name of what the JSON writer itself could not write in a plain copy (``_plain_copy``), read from its
    own exception by its exact type and its own words (its arguments, never its ``str``), or None. No code of the
    plugin's runs while the copy is written, so every ``RecursionError`` there is the writer's own depth: "a value
    nested too deep", whatever words the interpreter gave it."""
    if type(exc) is RecursionError:
        return _NESTED
    if type(exc) is ValueError:
        args = _ARGS(exc)
        text = args[0] if len(args) == 1 and type(args[0]) is str else ""
        if text.startswith("Out of range float values are not JSON compliant"):
            return _NOT_FINITE
        if text.startswith("Exceeds the limit (") and "integer string conversion" in text:
            return _int_too_long()
    return None


def _as_json(value: object) -> tuple[str | None, bytes]:
    """``value`` written as a frame's JSON (as ``framing.encode_frame`` writes it): ``(None, its bytes)``, or
    ``(the name of what cannot be written, b"")``. The value is copied into plain values first (``_plain_copy``),
    and only the copy is written. Named here: a type JSON has no form for, a key that is not text, NaN, a value
    that holds itself, a value nested too deep, an int longer than the interpreter writes, a lone surrogate. A copy
    over ``MAX_FRAME_BYTES`` whatever its text is never written: ``_OVERSIZE``, or too deep where it is both. Any
    exception the value's own code raises while it is copied (a ``dict`` subclass's ``items``, or the iteration
    of what it returns), a ``TypeError`` or a ``ValueError`` too, passes to the caller: ``answer_call`` runs this
    inside its guard and names it by its type; ``_frame_of`` lets it pass on, and nothing of the end is kept."""
    try:  # the exact-type copy first; on anything it does not copy itself, the full copy from the top
        problem, plain = None, _exact_copy(value)
    except (_NotExact, RecursionError):
        problem, plain = _plain_copy(value)
    if problem is not None:
        return problem, b""
    if _passes(plain, MAX_FRAME_BYTES):  # a container met many times is small here and written at every place
        return (_NESTED if _too_deep(plain) else _OVERSIZE), b""
    try:
        written = json.dumps(plain, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        problem = _encoder_fault(exc)
        if problem is None:
            raise
        return problem, b""
    try:
        return None, written.encode("utf-8")
    except UnicodeEncodeError:
        return "str (it holds a lone surrogate)", b""


def _frame_of(message: dict) -> tuple[str | None, dict | None, bytes | None]:
    """A message an end sends, written as its frame BEFORE anything of the end is kept: ``(None, its plain copy, its
    frame)``, or ``(its field and what in it cannot be written, None, None)``. Each field's value is copied into plain
    values and written as JSON first (``_as_json``), so what cannot be written (a lone surrogate, a type JSON has no
    form for, NaN) is named with its field; the frame is then encoded from those plain copies, never from a value
    the caller handed in. A frame over ``MAX_FRAME_BYTES`` is named so."""
    plain, too_large = {}, f"the message is larger than a frame holds ({MAX_FRAME_BYTES} bytes, MAX_FRAME_BYTES)"
    for field, value in message.items():
        problem, written = _as_json(value)
        if problem is not None:
            return too_large if problem is _OVERSIZE else f"{field}: {problem}", None, None
        plain[field] = json.loads(written)
    try:
        return None, plain, encode(plain)
    except FrameError as exc:
        if str(exc) != "frame_too_large":
            raise
        return too_large, None, None


def _unsendable(kind: str, problem: str) -> str:
    return (f"{kind}: {problem}: it cannot be written as a frame, so nothing was sent and this end is as it was "
            "before; send plain JSON (objects with text keys, lists, text without a lone surrogate, finite numbers, "
            "true, false, null)")


def _envelope(kind: str, field: str, id_: int, empty: object) -> int:
    """The bytes of one answer's frame body around its one variable field (written as ``encode_frame`` writes)."""
    if type(id_) is int and 0 <= id_ <= MAX_ID and type(kind) is str and type(field) is str:
        # Compact JSON with one decimal digit reserved for the id.
        if kind == "result" and field == "value" and empty is None:
            return len('{"type":"result","id":0,"value":null}') - 1 + len(str(id_))
        if kind == "core" and field == "bytes_b64" and type(empty) is str and empty == "":
            return len('{"type":"core","id":0,"bytes_b64":""}') - 1 + len(str(id_))
    return len(json.dumps({"type": kind, "id": id_, field: empty}, separators=(",", ":")).encode("utf-8"))


def _too_large(what: str, size: int | str) -> str:
    return (f"{what} is {size} bytes as a frame; a frame holds at most {MAX_FRAME_BYTES} bytes (MAX_FRAME_BYTES), "
            "so it is too large to send and nothing of it was sent. Ask for less at a time")


# The arguments whose type the channel itself knows: each is non-empty text. Every other argument is the plugin's own
# JSON value, checked by whoever reads it (the operator command by daemon/plugins.py, against o7.operator.v0).
_TEXT_ARGS = {"surface": ("kind", "name")}


def check_call(message: dict) -> None:
    """Refuse a ``call`` message whose name or arguments are not the channel's own, before any handler is looked
    up or run: a reserved name (``call_reserved``), a name not on the list (``call_unknown``), arguments that are
    not an object holding exactly the call's names, or an argument the channel types that is not non-empty text
    (``call_args_invalid``). Raises ChannelRefusal; returns None when the call may go on. Both ends check with it:
    the daemon before it sends (daemon/host_units.py) and the host before it answers (``answer_call``)."""
    name, args = message["name"], message["args"]
    if name in RESERVED_CALL_NAMES:
        raise ChannelRefusal("call_reserved", f"{name}: {RESERVED_TEXT}")
    if name not in CALL_NAMES:
        raise ChannelRefusal("call_unknown", name)
    if type(args) is not dict or set(args) != set(CALL_NAMES[name]):
        raise ChannelRefusal("call_args_invalid", f"{name} takes: {', '.join(CALL_NAMES[name]) or 'nothing'}")
    for arg in _TEXT_ARGS.get(name, ()):
        if type(args[arg]) is not str or not args[arg]:
            raise ChannelRefusal("call_args_invalid", f"{name}: {arg} is non-empty text")


def answer_call(message: dict, handlers: Mapping[str, Callable[..., Any]]) -> dict:
    """The receiving side's answer to one checked ``call`` message: a ``result`` or a ``refusal``.

    ``handlers`` maps a call name to the plugin function that answers it. A reserved name and a name
    not on the list are refused before ``handlers`` is looked at, so nothing runs; so is a name on the
    list whose arguments are not exactly its own. A handler that raises is ``call_failed``, naming
    only the exception's type. A handler that raises ``SystemExit`` (it tried to end the host process)
    is ``call_failed`` too, with words that say so, and the host goes on. The value is written as JSON
    inside the same guard as the handler: a value that cannot be written (a set, bytes, a date, NaN) is
    ``call_failed`` naming the value's type, and a value whose own code raises while it is written (a
    ``dict`` subclass's ``items``) is ``call_failed`` naming that exception's type (``SystemExit`` with
    the same words as above). Every other exception of the handler or of its value's own code, a
    ``BaseException`` too, is ``call_failed`` (``GeneratorExit``, a subclass of its own). Only
    ``KeyboardInterrupt`` passes: it is the person's own interrupt of the host process, and an answer
    must not swallow it. The result holds the checked copy of the value (the JSON text that was checked,
    read again), never the live object, so nothing of the plugin's code runs when it is sent. A result
    whose frame would pass ``MAX_FRAME_BYTES`` is ``call_failed`` saying it is too large to send. So the
    sending loop never meets a value it cannot write. A type is named by its own name as the interpreter keeps it
    (``a value of an unnamed type`` where that name cannot be shown), and nothing of the value or of its type is
    called to name it (module header).
    """
    name, args = message["name"], message["args"]
    try:
        check_call(message)
        handler = handlers.get(name)
        if not callable(handler):
            raise ChannelRefusal("call_not_offered", name)
        try:
            problem, text = _as_json(handler(*(args[arg] for arg in CALL_NAMES[name])))
        except KeyboardInterrupt:
            raise
        except SystemExit:
            raise ChannelRefusal("call_failed", _SYSTEM_EXIT) from None
        except BaseException as exc:  # noqa: BLE001 - the plugin's failure is answered typed, never guessed around
            raise ChannelRefusal("call_failed", _type_name(type(exc))) from None
        if problem is _OVERSIZE:
            raise ChannelRefusal("call_failed", _too_large("the function's result", f"more than {MAX_FRAME_BYTES}"))
        if problem is not None:
            raise ChannelRefusal("call_failed", f"{problem}: the function returned a value that cannot be written as "
                                 "JSON; a call returns plain JSON (objects with text keys, lists, text, finite "
                                 "numbers, true, false, null)")
        size = _envelope("result", "value", message["id"], None) - len("null") + len(text)
        if size > MAX_FRAME_BYTES:
            raise ChannelRefusal("call_failed", _too_large("the function's result", size))
    except ChannelRefusal as exc:
        return refusal(message, exc)
    return {"type": "result", "id": message["id"], "value": json.loads(text)}


def _running(mark: object) -> bool:
    """True while ``mark``, the frame of the section that set an end's mark on this thread, is still running on
    this thread's stack: then a request is made from inside that section and is refused. A mark whose section
    is no longer on the stack is stale (an exception raised by a trace or monitoring function at a line where the
    section could not clear it, the line of a ``try:`` or the first line of a ``finally``, left it set): it
    refuses nothing, and the next section sets its own. Only a set mark is looked at: a section that finds none
    walks no stack."""
    if mark is None:
        return False
    frame = sys._getframe(1)
    while frame is not None:
        if frame is mark:
            return True
        frame = frame.f_back
    return False


# What stopped a request inside an end's lock: the words are made, and the exception raised, after it is let go.
_STOP_ENDED, _STOP_FORM, _STOP_SECOND_HELLO, _STOP_SETTLE = 1, 2, 3, 4


class _Order:
    """What both ends hold alike: the channel's order and the one lock of an end (module header).

    Every section (``_take``, ``call``, ``load``) reads this thread's mark of this end FIRST, before its
    message is checked: a section that finds it set changes nothing, checks nothing and is refused with
    ``ChannelReentered`` at once. A section sets the mark before its lock is taken and clears it after the
    lock is let go, so no line run under the lock is outside it. The lock is still re-entrant, so that no
    request from the thread inside an end could ever wait on it. Under the lock only the end's own plain values are read and
    written (ints, flags, the set of open ids, the dict of answers) and the message's type and id, read into
    plain values before it; the message itself is only kept there. Every refusal is made after the lock.
    """

    def __init__(self, receiver: str) -> None:
        self._receiver, self._lock = receiver, threading.RLock()
        self._inside = threading.local()  # this end's mark for each thread: ``on`` names the section's own frame
        self._hello, self._ended = False, False

    def _is_inside(self) -> bool:
        """True when the calling thread is inside this end's section now, so that a request of its own on
        this end would be refused ``ChannelReentered``. A program above the end asks first and refuses such a
        request before it sends anything. Never waits: it reads only this thread's own mark (``_depth``)."""
        return bool(self._depth)

    @property
    def _depth(self) -> int:
        """1 while this thread is inside this end (its mark names a section still running on its stack), else 0."""
        return 1 if _running(getattr(self._inside, "on", None)) else 0

    def bye(self, reason: str = "") -> bytes:
        """The frame of this end's own ``bye``; the channel ends at this end as when it takes a bye: every later
        message is refused ``message_invalid`` and nothing more is sent. ``ValueError`` when the channel ended
        already (nothing is sent) or ``reason`` is not text of at most 200 characters (the channel stays up);
        ``ValueError`` naming ``reason`` when it cannot be written as a frame (a lone surrogate): the frame is
        written before the channel is ended, so nothing is sent and the channel stays up; ``ChannelReentered``
        from the thread inside this end already. The caller sends the frame."""
        message = {"type": "bye", "reason": reason}
        try:
            return self._take(message, send=True)
        except ChannelRefusal as exc:
            raise ValueError(_ENDED_SEND if exc.detail == _ENDED else
                             "bye: a reason is text of at most 200 characters; nothing was sent") from None

    def _take(self, message: object, settle: Callable[[dict], bool] | None = None,
              send: bool = False) -> dict | bytes | None:
        """``message`` checked and taken in the channel's order, or ``ChannelRefusal``.

        With ``send`` the message is this end's own (a ``bye``): it is written as its frame (``_frame_of``) after it
        is checked and before the lock, and the frame is returned; one that cannot be written is a ``ValueError``
        naming its field and changes nothing.

        ``None`` for a ``hello`` or a ``bye`` (nothing to answer). After a ``bye`` every message is refused,
        whatever its form, but a refusal of its own form, which is dropped (``None``). ``settle(kind, id_, checked)`` runs under the end's lock for every other message,
        with its type and id as plain values, and returns True when the message is refused (it then changed
        nothing). From the thread inside this end already: ``ChannelReentered`` before anything of ``message``
        is checked, and nothing is taken.
        """
        inside = self._inside
        if _running(getattr(inside, "on", None)):
            raise ChannelReentered()
        inside.on = sys._getframe()
        try:
            try:
                checked, form = check_message(message, receiver=self._receiver), None
            except ChannelRefusal as exc:
                checked, form = None, exc
            # Plain values, read before the lock: check_message holds the type an exact str and the id an exact
            # int or None, under field names that are exact str, so these reads run nothing of the caller's.
            kind = checked["type"] if checked is not None else None
            id_ = checked.get("id") if checked is not None else None
            problem, frame = None, None
            if send and checked is not None:
                problem, _, frame = _frame_of(checked)
            stop, keep = 0, True
            with self._lock:
                if self._ended:
                    stop = _STOP_ENDED
                elif form is not None or problem is not None:  # out of form, or a frame that cannot be written
                    stop = _STOP_FORM
                elif kind == "bye":
                    self._ended, keep = True, False
                elif kind == "hello":
                    if self._hello:
                        stop = _STOP_SECOND_HELLO
                    else:
                        self._hello, keep = True, False
                elif settle is not None and settle(kind, id_, checked):
                    stop = _STOP_SETTLE
        finally:
            inside.on = None
        if stop == _STOP_ENDED:
            if kind == "refusal":  # a refusal after a bye is dropped: two ended ends fall silent (module header)
                return None
            raise ChannelRefusal("message_invalid", _ENDED)
        if problem is not None:  # nothing of the end was kept for it
            raise ValueError(_unsendable(kind, problem))
        if stop == _STOP_FORM:
            raise form
        if stop == _STOP_SECOND_HELLO:
            raise ChannelRefusal("message_invalid", _SECOND_HELLO)
        if stop == _STOP_SETTLE:
            raise ChannelRefusal("message_invalid", f"result: id {id_} answers no call this host sent")
        if send:
            return frame
        return checked if keep else None


class DaemonEnd(_Order):
    """The daemon's side of the channel of one loaded plugin.

    ``core`` is the core service (``CoreService``); its client is taken once, here, for
    ``plugin_id``: that is the caller of every ``core`` message on this channel, set from the
    channel and never read from a message. ``receive`` answers what needs an answer (a ``core``
    request, a host's ``call``, or a refusal of a message it cannot take) and returns ``None`` for the
    rest (``hello``, ``refusal``, ``bye``). The daemon offers no call of its own in this release: a
    host's call is ``call_reserved``, ``call_unknown`` or ``call_not_offered``, and nothing runs. This
    end sends no call either, so every ``result`` is for an id it never called and is refused
    ``message_invalid``, as at a host. The channel's order (``bye``, a second ``hello``) and the one lock
    are as the module header says; the core request runs outside the lock.

    ``core`` None is a daemon with no core boundary (no breaker store): every ``core`` message is then answered
    ``core_unavailable`` with ``CORE_UNAVAILABLE_DETAIL``, and nothing reaches a core.
    """

    def __init__(self, plugin_id: str, core: Any) -> None:
        if type(plugin_id) is not str or not _PLUGIN_ID.fullmatch(plugin_id) or plugin_id == HOST:
            raise ValueError("a plugin host's channel is opened for one plugin id, never for the host")
        super().__init__("daemon")
        self.plugin_id = plugin_id
        self._core = None if core is None else core.client_for(plugin_id)

    def load(self, plugin_id: str, manifest: bytes, files: Mapping[str, bytes], *, id_: int | None = None) -> bytes:
        """The frame of one ``load`` for this channel's plugin; any other plugin id is refused (one channel
        per loaded plugin). The channel holds the package sizes itself: a manifest over ``MAX_MANIFEST_BYTES``
        or a file over ``MAX_ARTIFACT_BYTES`` is ``load_too_large`` before any frame is built, and so is a
        package that does not fit one load frame. After a ``bye`` nothing is sent (``ValueError``).

        ``id_``: the load's own id (host.v1.json draft 11), drawn by the caller from the ids of its calls on this
        channel; the host answers such a load with one ``result`` or one ``refusal`` carrying it. None builds the
        load of draft 10, byte for byte. An id that is not a whole number from 0 to ``MAX_ID`` is
        ``message_invalid`` (``load: id``) and nothing is built."""
        if plugin_id != self.plugin_id:
            raise ValueError("one channel per loaded plugin: a load names the plugin the channel was opened for")
        inside = self._inside
        if _running(getattr(inside, "on", None)):
            raise ChannelReentered()
        inside.on = sys._getframe()
        try:
            with self._lock:
                ended = self._ended
        finally:
            inside.on = None
        if ended:
            raise ValueError(_ENDED_SEND)
        if len(manifest) > MAX_MANIFEST_BYTES:
            raise _manifest_too_large(len(manifest))
        for path, data in files.items():
            if len(data) > MAX_ARTIFACT_BYTES:
                raise _file_too_large(path, len(data))
        message = {"type": "load", "plugin_id": plugin_id, "manifest_b64": base64.b64encode(manifest).decode("ascii"),
                   "files": {path: base64.b64encode(data).decode("ascii") for path, data in files.items()}}
        if id_ is not None:
            message["id"] = id_
        return encode(check_message(message, receiver="host"))

    def receive(self, message: object) -> dict | None:
        """The answer to one message from the host, or ``None``. The caller hands ``message`` over: it is kept
        as it is, without a copy, and the caller does not change it afterwards."""
        try:
            checked = self._take(message)
        except ChannelRefusal as exc:
            return refusal(message, exc)
        if checked is None:
            return None
        if checked["type"] == "call":
            return answer_call(checked, {})
        if checked["type"] == "result":
            exc = ChannelRefusal("message_invalid", f"result: id {checked['id']} answers no call the daemon sent")
            return refusal(message, exc)
        if checked["type"] != "core":
            return None
        if self._core is None:
            return refusal(message, ChannelRefusal("core_unavailable", CORE_UNAVAILABLE_DETAIL))
        answer = base64.b64encode(self._core(base64.b64decode(checked["bytes_b64"], validate=True))).decode("ascii")
        size = _envelope("core", "bytes_b64", checked["id"], "") + len(answer)
        if size > MAX_FRAME_BYTES:
            return refusal(message, ChannelRefusal("call_failed", _too_large("the core's answer", size)))
        return {"type": "core", "id": checked["id"], "bytes_b64": answer}


def _refuse_held(handlers: Mapping[str, Callable[..., Any]]) -> None:
    """A plugin that offers a function under a held call name is refused ``call_reserved`` with the reserved words,
    before any end is made for it: a held name is the core's, and no plugin takes it first."""
    for name in list(handlers):
        if type(name) is str and name in _HELD_CALL_NAMES:  # the type first: no value's own comparison runs
            raise ChannelRefusal("call_reserved", f"{name}: {RESERVED_TEXT}")


class HostEnd(_Order):
    """The host's side of one channel.

    ``handlers`` maps a call name to the plugin function that answers it. ``call`` makes a call the host sends the
    daemon (a broker handle by name, once one is built) and keeps its id open; an id past ``MAX_ID`` is never handed
    out (``ValueError``). ``receive`` answers a daemon ``call`` through ``answer_call`` and takes a ``result`` only
    for an id it has open: a result for an id this host never called, or one already answered, is refused. What an
    open call got back (its ``result`` or ``refusal``) is kept under its id until ``take_answer`` takes it;
    ``answers`` is a copy of them. At this head this end drops a ``core`` answer and a ``load``: ``receive`` checks
    them and returns ``None``, and nothing of them is kept; the host program above this end takes them. The
    channel's order (``bye``, a second ``hello``) and the one lock are as the module header says; a handler runs
    outside the lock. A plugin's functions may not offer a held call name: ``handlers`` naming one is refused
    ``call_reserved`` with the reserved words before the end is made (``ChannelRefusal``), so no plugin takes a name
    the core holds.
    """

    def __init__(self, handlers: Mapping[str, Callable[..., Any]]) -> None:
        _refuse_held(handlers)
        super().__init__("host")
        self._handlers, self._open, self._next_id = handlers, set(), 0
        self._answers: dict[int, dict] = {}

    @property
    def answers(self) -> dict[int, dict]:
        """What each call got back (its ``result`` or ``refusal``) and ``take_answer`` has not taken, under its id:
        a new dict, copied under the end's lock, so another thread's ``receive`` never changes it while it is read."""
        lock = self._lock  # LockWalkTests pins each ``with self._lock`` to the four sections that serve a message
        with lock:
            return dict(self._answers)

    def take_answer(self, id_: int) -> dict | None:
        """The answer kept under ``id_``, which the end then keeps no more; ``None`` where none is kept (the call is
        still open, its answer was taken, or ``id_`` is no id: nothing of such a value is hashed or compared)."""
        if not _is_id(id_):
            return None
        lock = self._lock
        with lock:
            return self._answers.pop(id_, None)

    def call(self, name: str, args: Mapping[str, Any] | None = None) -> dict:
        """One call the host sends, with the next id, kept open; ``ValueError`` after a ``bye`` or past
        ``MAX_ID``; ``ChannelReentered`` from the thread inside this end already (no id is used). The call is
        written as its frame with the largest id (``_frame_of``) before an id is used: a ``name`` or ``args``
        that cannot be written (a lone surrogate, a value JSON has no form for) or a frame over
        ``MAX_FRAME_BYTES`` is a ``ValueError`` naming it, no id is used and no call is kept open. What is
        returned holds that plain copy of ``name`` and ``args``, so its frame can be written."""
        inside = self._inside
        if _running(getattr(inside, "on", None)):
            raise ChannelReentered()
        stop, id_ = None, None
        inside.on = sys._getframe()
        try:
            problem, plain, _ = _frame_of({"type": "call", "id": MAX_ID, "name": name, "args": dict(args or {})})
            with self._lock:
                if self._ended:
                    stop = _ENDED_SEND
                elif self._next_id > MAX_ID:
                    stop = _IDS_USED
                elif problem is None:  # only a call whose frame was written uses an id and is kept open
                    id_ = self._next_id
                    self._next_id = id_ + 1
                    self._open.add(id_)
        finally:
            inside.on = None
        if stop is not None:
            raise ValueError(stop)
        if problem is not None:
            raise ValueError(_unsendable("call", problem))
        return {"type": "call", "id": id_, "name": plain["name"], "args": plain["args"]}

    def _settle(self, kind: str, id_: int | None, checked: dict) -> bool:
        """Under the end's lock, with the message's type and id as plain values read before it: a result or a
        refusal for an open call is taken, and only once; the message is only kept. True when a result answers
        no open call (it is refused, after the lock, and nothing is taken)."""
        if kind != "result" and kind != "refusal":
            return False
        if id_ in self._open:
            self._open.discard(id_)
            self._answers[id_] = checked
            return False
        return kind == "result"

    def receive(self, message: object) -> dict | None:
        """The answer to one message from the daemon, or ``None``. The caller hands ``message`` over: it is
        kept as it is, without a copy (``answers`` holds that very object), and the caller does not change it
        afterwards."""
        try:
            checked = self._take(message, self._settle)
        except ChannelRefusal as exc:
            return refusal(message, exc)
        if checked is not None and checked["type"] == "call":
            return answer_call(checked, self._handlers)
        return None
