"""A supervised warm worker process that runs code-mode cells away from the host.

``CodeModeWorker`` starts one child Python (``-I -B``, so no user site, no environment knobs and no
bytecode writes) with an environment from ``child_env.build_child_env``: on Windows that keeps
``SYSTEMROOT``, ``COMSPEC``, ``TEMP`` and ``TMP`` and drops every other parent name; elsewhere it is
the POSIX allowlist with a private temp root. Parent and child speak length-prefixed JSON frames
(4-byte big-endian length, then canonical ASCII JSON) over the child's stdin and stdout; every frame
is bounded on both sides. The child stays warm between cells. Every request carries a fresh ``req_id``
and its reply must carry the same one; any other frame costs the child its life and is never delivered.

The parent owns the deadline. A cell that has not answered within ``deadline_s`` gets its child
killed and reaped, the reader thread joined and the pipes closed; the reply is ``DEADLINE_EXCEEDED``
with no payload, no widget and no partial receipt from the child. The next run starts a new child.
The child refuses, through an audit hook, every socket event and every event that starts a process or
loads a native library, since either could open a socket out of the hook's sight. Host tool handlers
stay in the parent: a cell in the worker has no tools, and inputs its grant does not name are not sent.

Standard library only. Use it as a context manager, or call ``close``.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import suppress

from ..child_env import build_child_env
from ..plugin_host.polyglot_abi import HostGrant
from .codemode import (KIT_ARCHETYPES, KIT_KINDS, SPANS, SCHEMA, RECEIPT_KEYS, PAYLOAD_CAP, MAX_WIDGET_BYTES,
                       CellBudget, CellOutcome, SpanStore, canonical_json, check_grant,
                       _Refusal, _visible_inputs, refused_outcome, run_cell)

__all__ = ["CodeModeWorker", "MAX_REQUEST_BYTES", "MAX_RESPONSE_BYTES"]

_LEN = struct.Struct(">I")
MAX_REQUEST_BYTES = 16 << 20
MAX_RESPONSE_BYTES = 64 << 20
_CHILD_SLACK_S = 1.0
_START_TIMEOUT_S = 30.0
# Parent names the child may need; build_child_env applies its own policy on top.
_WANTED = ("SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "TMPDIR", "WINDIR", "PATHEXT", "LANG", "LC_ALL", "TZ")
# str.upper folds U+017F, U+FB06 and others into ASCII letters; environment names fold A-Z only.
_ASCII_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_MAX_COUNT = (1 << 63) - 1
_MAX_QUEUED = 4  # one reply is ever due; a child that sends more is not read further
_REFUSED = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# Audit events of a new process or a native library, by prefix: "os.spawn" covers "os.spawnv" too.
_SPAWNS = ("subprocess.", "os.system", "os.exec", "os.fork", "os.posix_spawn", "os.spawn", "os.startfile",
           "pty.spawn", "_winapi.CreateProcess", "ctypes.")
_BOOT = ("import sys; sys.path.insert(0, sys.argv[1]); "
         "from recursion_core.gui.codemode_worker import _serve; _serve()")
_CORE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _nt_getenv(name: str) -> str | None:
    """The value Windows itself holds for ``name``, or None."""
    import ctypes
    get = ctypes.WinDLL("kernel32", use_last_error=True).GetEnvironmentVariableW
    get.argtypes, get.restype = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32), ctypes.c_uint32
    held = ctypes.create_unicode_buffer(32768)  # the longest value Windows allows, with its NUL
    ctypes.set_last_error(0)
    size = get(name, held, len(held))
    if size >= len(held) or (size == 0 and ctypes.get_last_error() != 0):
        return None
    return held.value


def _parent_env() -> dict:
    """The parent's ``_WANTED`` names, matched in any ASCII case and never by a Unicode look-alike.

    On Windows ``os.environ`` upper-cased its keys with ``str.upper`` when it was built, so a look-alike may
    already sit under the ASCII name. Values are therefore read again from Windows, which keeps them apart.
    """
    found = {k: v for k, v in os.environ.items() if k.translate(_ASCII_UPPER) in _WANTED}
    if hasattr(sys, "getwindowsversion"):  # a real Windows host, not only os.name
        held = {name: _nt_getenv(name) for name in found}
        found = {name: value for name, value in held.items() if value is not None}
    return found


def _frame_bytes(frame: dict) -> bytes:
    # Each field gets the whole canonical_json depth: a widget at that limit still fits its frame.
    return b"{" + b",".join(canonical_json(key) + b":" + canonical_json(frame[key])
                            for key in sorted(frame)) + b"}"


def _write(stream, value, limit=MAX_RESPONSE_BYTES) -> None:
    data = _frame_bytes(value)
    if len(data) > limit:
        raise ValueError("frame over its bound")
    stream.write(_LEN.pack(len(data)) + data)
    stream.flush()


def _members(pairs) -> dict:
    """One JSON object; a repeated name would let two readers of one frame see different values."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate name in a frame")
    return found


def _read(stream, limit, *, members=_members):
    head = stream.read(_LEN.size)
    if len(head) != _LEN.size:
        return None
    (size,) = _LEN.unpack(head)
    if size > limit:
        raise ValueError("frame over its bound")
    data = stream.read(size)
    if len(data) != size:
        return None
    return json.loads(data.decode("ascii"), object_pairs_hook=members)


def _outcome_frame(outcome, held, req_id=None):
    frame = {"op": "outcome", "payload": outcome.payload.decode("ascii"),
             "payload_sha256": outcome.payload_sha256, "receipt": outcome.receipt,
             "widget": outcome.widget, "refused": outcome.refused, "spans": held}
    if req_id is not None:
        frame["req_id"] = req_id
    return frame


def _write_outcome(stream, outcome, held, limit=MAX_RESPONSE_BYTES, req_id=None):
    # Raw result limits and JSON wire limits differ: escaping can double a span.
    # Keep the full result budget, but refuse deterministically if its frame cannot fit.
    frame = _outcome_frame(outcome, held, req_id)
    if len(_frame_bytes(frame)) > limit:
        frame = _outcome_frame(refused_outcome("RESPONSE_BYTES", day=outcome.receipt["day"]), [], req_id)
    _write(stream, frame, limit)


def _validated_outcome(reply, req_id=None, *, day=None, caps=None):
    """Validate the whole wire schema before exposing any child data or storing spans.

    With a ``req_id`` the frame must carry exactly that id; without one it must carry none. The receipt
    must carry exactly ``day``, or some ISO date when the child chose it. With ``caps`` the widget must be
    one those capabilities allow. No text of the child's own choosing passes its own bound: only the
    payload, the widget and the span have room for data.
    """
    def require(ok):
        if not ok:
            raise ValueError("invalid outcome frame")

    def digest(value):
        return (type(value) is str and len(value) == 64 and
                all(c in "0123456789abcdef" for c in value))

    def natural(value):
        return type(value) is int and 0 <= value <= _MAX_COUNT

    keys = {"op", "payload", "payload_sha256", "receipt", "widget", "refused", "spans"}
    if req_id is not None:
        keys.add("req_id")
    require(type(reply) is dict and set(reply) == keys)
    require(req_id is None or (type(reply["req_id"]) is str and reply["req_id"] == req_id))
    require(reply["op"] == "outcome")
    require(type(reply["payload"]) is str and reply["payload"].isascii())
    payload = reply["payload"].encode("ascii")
    require(len(payload) <= PAYLOAD_CAP and digest(reply["payload_sha256"]))
    require(hashlib.sha256(payload).hexdigest() == reply["payload_sha256"])
    refused, widget, receipt = reply["refused"], reply["widget"], reply["receipt"]
    require(refused is None or (type(refused) is str and _REFUSED.fullmatch(refused) is not None))
    require(widget is None or type(widget) is dict)
    if widget is not None:
        kind = widget.get("kind")
        require(type(kind) is str and kind in KIT_KINDS)
        require(caps is None or kind not in KIT_ARCHETYPES or
                "widget." + KIT_ARCHETYPES[kind].lower() in caps)
        require(len(canonical_json(widget)) <= MAX_WIDGET_BYTES)
    require(type(receipt) is dict and set(receipt) == set(RECEIPT_KEYS))
    require(receipt["schema"] == SCHEMA and type(receipt["day"]) is str)
    require(_DAY.fullmatch(receipt["day"]) is not None if day is None else receipt["day"] == day)
    require(receipt["input_sha256"] is None or digest(receipt["input_sha256"]))
    for key in ("steps", "tool_bytes", "context_bytes"):
        require(natural(receipt[key]))
    require(receipt["context_bytes"] == len(payload))
    require(receipt["context_sha256"] == reply["payload_sha256"])
    require(type(receipt["refusal_codes"]) is list and
            receipt["refusal_codes"] == ([] if refused is None else [refused]))
    require(refused is None or (payload == b"" and widget is None))
    # A cell in the worker has no tools, so a receipt that names a call is not one of its receipts.
    require(type(receipt["calls"]) is list and not receipt["calls"] and receipt["tool_bytes"] == 0)
    require(type(receipt["elision_spans"]) is list and len(receipt["elision_spans"]) <= 1)
    require(type(reply["spans"]) is list and len(reply["spans"]) == len(receipt["elision_spans"]))
    held = []
    for span, pair in zip(receipt["elision_spans"], reply["spans"]):
        require(type(span) is dict and set(span) == {"start", "end", "sha256"})
        require(natural(span["start"]) and span["start"] == 0 and natural(span["end"]) and
                digest(span["sha256"]))
        require(type(pair) is list and len(pair) == 2)
        require(pair[0] == span["sha256"] and type(pair[1]) is str and pair[1].isascii())
        raw = pair[1].encode("ascii")
        require(len(raw) == span["end"] and hashlib.sha256(raw).hexdigest() == pair[0])
        held.append((pair[0], raw))
    require(refused is None or not held)
    return CellOutcome(payload, reply["payload_sha256"], receipt, widget, refused), held


class CodeModeWorker:
    """One warm child at a time; ``run`` is serialized, ``close`` reaps everything it started."""

    def __init__(self, *, python: str | None = None, spans: SpanStore | None = None):
        self._python = sys.executable if python is None else python
        self._spans = SPANS if spans is None else spans
        self._lock = threading.Lock()
        self._proc = None
        self._reader = None
        self._frames = None
        self._home = None
        self._timer = None  # the send watchdog; set before it starts, cleared only once it has stopped
        self.kills = 0
        self.starts = 0
        self.last_returncode = None
        self.env_names = ()

    # -- lifecycle --------------------------------------------------------------------------

    def __enter__(self):
        with self._lock:
            self._ensure()
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    @property
    def pid(self):
        proc = self._proc
        return None if proc is None else proc.pid

    def _ensure(self) -> None:
        # A frame nobody asked for (or the reader's end mark) means this child cannot answer in step, and
        # a watchdog still held means an interrupted send whose cleanup was itself interrupted.
        if (self._proc is not None and self._timer is None and self._proc.poll() is None
                and self._frames.empty()):
            return
        if self._proc is not None or self._timer is not None:
            self._reap(kill=True)
        try:
            self._start()
        except BaseException:
            self._reap(kill=True)
            raise

    def _start(self) -> None:
        self._home = tempfile.mkdtemp(prefix="csl-codemode-")
        env = build_child_env("codex", home=self._home, auth_mode="subscription",
                              parent=_parent_env()).to_dict()
        self.env_names = tuple(sorted(env))
        argv = [self._python, "-I", "-B"]
        if getattr(sys.flags, "gil", None) == 0:
            argv += ["-X", "gil=0"]
        argv += ["-c", _BOOT, _CORE]
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, env=env, cwd=self._home)
        self.starts += 1
        self._frames = queue.Queue(_MAX_QUEUED)
        self._reader = threading.Thread(target=self._pump, args=(self._proc.stdout, self._frames),
                                        name="codemode-worker-reader", daemon=True)
        self._reader.start()
        hello = self._next(_START_TIMEOUT_S)
        if type(hello) is not dict or hello.get("op") != "ready":
            raise RuntimeError("the code-mode worker did not start")

    @staticmethod
    def _pump(stream, frames) -> None:
        frame = True
        while frame is not None:
            try:
                frame = _read(stream, MAX_RESPONSE_BYTES)
            except Exception:  # also RecursionError and MemoryError: the waiter always gets an end mark
                frame = None
            try:
                frames.put_nowait(frame)
            except queue.Full:
                return

    def _next(self, timeout):
        try:
            return self._frames.get(timeout=max(timeout, 0.0))
        except queue.Empty:
            return TimeoutError

    def _send(self, data: bytes, deadline_s: float) -> str | None:
        """Write one request; a refusal code if the child is gone or did not read it by the deadline."""
        proc, expired, lost = self._proc, threading.Event(), False

        def expire():
            expired.set()
            with suppress(OSError):
                proc.kill()  # closes the pipe's read end, which ends a blocked write

        try:
            # Held on self first: an interrupt anywhere from here on leaves it for _reap and close to stop.
            self._timer = threading.Timer(deadline_s, expire)
            self._timer.daemon = True
            self._timer.start()
            proc.stdin.write(_LEN.pack(len(data)) + data)
            proc.stdin.flush()
        except (OSError, ValueError):
            lost = True
        finally:
            self._stop_timer()
        if expired.is_set():
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=10)
            self.kills += 1
            return "DEADLINE_EXCEEDED"
        return "WORKER_LOST" if lost else None

    def _stop_timer(self) -> None:
        timer = self._timer
        if timer is None:
            return
        timer.cancel()  # a thread that is only now starting sees this and ends at once
        for _ in range(10):
            try:
                timer.join(timeout=10)
                break
            except RuntimeError:  # start() was interrupted: its thread is about to run, or never will
                time.sleep(0.01)
        self._timer = None

    def _reap(self, *, kill: bool) -> None:
        proc, reader, home = self._proc, self._reader, self._home

        def end():
            if kill and proc.poll() is None:
                proc.kill()
                self.kills += 1

        def wait():
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            self.last_returncode = proc.returncode

        def wait_again():  # only an interrupted wait leaves the child without a return code
            if proc.returncode is None:
                wait()

        def join():
            if reader is not None and reader.is_alive():
                reader.join(timeout=10)

        stages = [self._stop_timer]
        if proc is not None:
            stages += [end, lambda: proc.stdin.close(), wait, wait_again]
        stages.append(join)
        if proc is not None:
            stages.append(lambda: proc.stdout.close())
        if home is not None:
            stages.append(lambda: shutil.rmtree(home, ignore_errors=True))
        # Each release is independent, including during a partially completed start. An interrupt of one
        # comes out only after the others have run: nothing else would ever end this child again.
        interrupted = None
        for stage in stages:
            try:
                stage()
            except Exception:
                pass
            except BaseException as error:
                interrupted = error if interrupted is None else interrupted
        self._proc = self._reader = self._home = self._frames = None
        if interrupted is not None:
            raise interrupted

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            try:
                if proc is not None and proc.poll() is None:
                    _write(proc.stdin, {"op": "exit"})
                    proc.wait(timeout=5)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
            finally:
                self._reap(kill=True)

    # -- one cell ---------------------------------------------------------------------------

    def run(self, source: str, inputs: dict, *, grant: HostGrant, budget: CellBudget | None = None,
            day: str | None = None) -> CellOutcome:
        budget = CellBudget() if budget is None else budget
        if type(budget) is not CellBudget or type(grant) is not HostGrant:
            raise TypeError("run takes a CellBudget and a HostGrant")
        if day is not None and type(day) is not str:
            raise TypeError("day must be a str or None")
        code = check_grant(grant)
        if code is not None:
            return refused_outcome(code, day=day)
        child_budget = {name: getattr(budget, name) for name in CellBudget.__slots__}
        # The child's own deadline is only a backstop; the parent's clock below decides.
        child_budget["deadline_s"] = min(budget.deadline_s + _CHILD_SLACK_S, 3600)
        req_id = os.urandom(16).hex()  # not a counter: a child cannot write the next id ahead of time
        try:
            # Filtered here as run_cell filters them: what the grant does not name stays in this process.
            request = {"op": "run", "req_id": req_id, "source": source, "day": day, "budget": child_budget,
                       "inputs": _visible_inputs(inputs, grant.capabilities), "grant": sorted(grant.capabilities)}
            data = canonical_json(request, "INPUT_INVALID")
        except Exception:
            return refused_outcome("INPUT_INVALID", day=day)
        if len(data) > MAX_REQUEST_BYTES:
            return refused_outcome("INPUT_INVALID", day=day)
        with self._lock:
            self._ensure()
            started = time.monotonic()
            try:
                code = self._send(data, budget.deadline_s)
                if code is not None:
                    self._reap(kill=True)
                    return refused_outcome(code, day=day)
                reply = self._next(budget.deadline_s - (time.monotonic() - started))
            except BaseException:  # an interrupted wait must not leave its reply for the next cell
                self._reap(kill=True)
                raise
            if reply is TimeoutError:
                self._reap(kill=True)
                return refused_outcome("DEADLINE_EXCEEDED", day=day)
            try:
                outcome, held = _validated_outcome(reply, req_id, day=day, caps=grant.capabilities)
            except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, _Refusal):
                self._reap(kill=True)
                return refused_outcome("WORKER_LOST", day=day)
            if time.monotonic() - started > budget.deadline_s:
                return refused_outcome("DEADLINE_EXCEEDED", day=day)
            for digest, raw in held:
                if time.monotonic() - started > budget.deadline_s:
                    return refused_outcome("DEADLINE_EXCEEDED", day=day)
                if not self._spans.put(digest, raw):
                    return refused_outcome("RESULT_BYTES", day=outcome.receipt.get("day", day))
            if time.monotonic() - started > budget.deadline_s:
                return refused_outcome("DEADLINE_EXCEEDED", day=day)
            return outcome


# ---------------------------------------------------------------------------------------------
# The child side.

def _deny_network(event, args) -> None:
    if event.startswith("socket.") or event in ("urllib.Request", "http.client.connect"):
        raise RuntimeError("the code-mode worker opens no sockets")
    if event.startswith(_SPAWNS):
        raise RuntimeError("the code-mode worker starts no process and loads no library")


def _serve() -> None:
    sys.addaudithook(_deny_network)
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    _write(stdout, {"op": "ready", "pid": os.getpid()})
    spans = SpanStore()
    while True:
        try:
            request = _read(stdin, MAX_REQUEST_BYTES, members=None)  # the parent's own canonical JSON
        except ValueError:
            return
        if type(request) is not dict or request.get("op") != "run":
            return
        req_id = request.get("req_id")
        if type(req_id) is not str:
            return
        budget = CellBudget(**request["budget"])
        grant = HostGrant(capabilities=frozenset(request["grant"]))
        outcome = run_cell(request["source"], request["inputs"], grant=grant, tools={}, budget=budget,
                           spans=spans, day=request["day"])
        held = []
        for span in outcome.receipt["elision_spans"]:
            raw = spans.get(span["sha256"])
            if raw is not None:
                held.append([span["sha256"], raw.decode("ascii")])
        _write_outcome(stdout, outcome, held, req_id=req_id)
