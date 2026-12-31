"""Host-owned S1 bindings, veto ledger, and per-surface state."""

from __future__ import annotations

import os
import re
import stat
import threading
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass

from ._surface_ir_contract import _IDENT, _SHA256, _ident

HISTORY_MAX = 256
EVENTS_MAX = 1024
SPOOL_MAX = 256

HUMAN = "human"
AGENT = "agent"
ACTIVE = "ACTIVE"
PINNED = "PINNED"
REVOKED = "REVOKED"
DISPATCHED = "DISPATCHED"
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
AUDIT_OK = "AUDIT_OK"
AUDIT_DEGRADED = "AUDIT_DEGRADED"
DATA_CLASS = "TOOL_DATA_ONLY"
LINES_VERSION = "csl-approval-lines/v1"


_HOST_ID = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}", re.ASCII)


def _host_id(value, what="identifier"):
    if type(value) is not str or not _HOST_ID.fullmatch(value):
        raise ValueError(f"invalid host {what}")
    return value


def _host_ids(items):
    kind = type(items)
    if kind is not list and kind is not tuple and kind is not set and kind is not frozenset:
        raise ValueError("expected a collection of host identifiers")
    return frozenset(_host_id(x) for x in items)


@dataclass(frozen=True, slots=True)
class ActionBinding:
    """Trusted host data: the set E2 effect an S1 ActionButton's action_id stands for."""
    action_id: str
    target: str
    capabilities: tuple

    def __post_init__(self):
        _ident(self.action_id, "binding.action_id")
        _host_id(self.target, "target")
        caps = tuple(sorted(_host_ids(self.capabilities)))
        if not 1 <= len(caps) <= 64:
            raise ValueError("an E2 binding requires 1..64 capabilities")
        object.__setattr__(self, "capabilities", caps)


def approval_lines(binding, *, human, surface_id, widget_digest, author_run_id, effective, mode,
                   hold_ttl_s, stop_epoch, state_rev, workspace_tree_epoch) -> list:
    """The ordered ASCII lines S0 shows for one E2 request. No widget label reaches them."""
    if type(binding) is not ActionBinding or type(mode) is not str or mode not in ("PER_CALL", "SESSION_HOLD"):
        raise ValueError("approval requires a host binding and a known mode")
    for value in (hold_ttl_s, stop_epoch, state_rev, workspace_tree_epoch):
        if type(value) is not int or value < 0:
            raise ValueError("approval counters must be non-negative integers")
    if type(widget_digest) is not str or not _SHA256.fullmatch(widget_digest):
        raise ValueError("invalid widget digest")
    return [
        LINES_VERSION,
        f"action={binding.action_id}",
        f"target={binding.target}",
        f"required={','.join(binding.capabilities)}",
        f"effective={','.join(sorted(_host_ids(effective)))}",
        f"human={_host_id(human)}",
        f"surface_id={_host_id(surface_id)}",
        f"widget_digest={widget_digest}",
        f"author_run_id={_host_id(author_run_id)}",
        f"mode={mode}",
        f"hold_ttl_s={hold_ttl_s if mode == 'SESSION_HOLD' else 0}",
        f"stop_epoch={stop_epoch}",
        f"state_rev={state_rev}",
        f"workspace_tree_epoch={workspace_tree_epoch}",
    ]


def _no_follow(path, flags):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)


class VetoLedger:
    """Permanent human refusals keyed by widget digest and action. Never cleared by this module.

    Given a path, every veto is appended and flushed to disk before it is reported, and the file
    is read back on start, so a refusal outlives the process. Without a path it lives in memory.

    One line per veto, and the line feed is the commit mark: ``add`` reports a veto only after its
    whole line, line feed included, is on disk. A last line without one is a write that never
    completed and was never reported, perhaps cut inside the action id, so it is not read as a
    veto; the file is cut back to its last line feed before anything else is appended. Every
    complete line must parse, or the ledger refuses to start. The file must be a plain file whose
    own name and folder are neither a link nor a junction (O_NOFOLLOW where the system has it,
    then the opened file and the name are compared). Folders above that one are the host's.
    """

    _LINE = re.compile(rb"veto ([0-9a-f]{64}) ([a-z][a-z0-9_]{0,39})", re.ASCII)

    def __init__(self, path=None):
        if path is not None:
            path = os.path.abspath(os.fspath(path))
            if type(path) is not str:
                raise ValueError("the veto ledger path is text")
        self._path = path
        self._keys = set()
        self._lock = threading.Lock()
        if path is not None:
            with self._opened() as fh:
                data = fh.read()
                end = data.rfind(b"\n") + 1
                for number, line in enumerate(data[:end].split(b"\n")[:-1], 1):
                    match = self._LINE.fullmatch(line)
                    if match is None:
                        raise ValueError(f"veto ledger line {number} is malformed")
                    self._keys.add((match[1].decode("ascii"), match[2].decode("ascii")))
                if end < len(data):
                    self._cut(fh, end)

    @contextmanager
    def _opened(self):
        folder = os.path.dirname(self._path)
        for name in (self._path, folder):
            if os.path.islink(name) or os.path.isjunction(name):
                raise ValueError("the veto ledger or its folder is a link or a junction")
        if os.path.lexists(self._path) and not stat.S_ISREG(os.lstat(self._path).st_mode):
            raise ValueError("the veto ledger is not a plain file")
        with open(self._path, "a+b", buffering=0, opener=_no_follow) as fh:
            opened, named = os.fstat(fh.fileno()), os.lstat(self._path)
            if not (stat.S_ISREG(opened.st_mode) and stat.S_ISREG(named.st_mode)
                    and (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino)):
                raise ValueError("the veto ledger is not the plain file at its path")
            fh.seek(0)
            yield fh

    @staticmethod
    def _cut(fh, end) -> None:
        fh.truncate(end)
        os.fsync(fh.fileno())

    def add(self, digest, action_id) -> None:
        """Record one refusal; on return it is on disk (with a path) and in the set."""
        if type(digest) is not str or not _SHA256.fullmatch(digest):
            raise ValueError("invalid widget digest")
        if type(action_id) is not str or not _IDENT.fullmatch(action_id):
            raise ValueError("invalid action id")
        key = (digest, action_id)
        with self._lock:
            if key in self._keys:
                return
            if self._path is not None:
                with self._opened() as fh:
                    size = os.fstat(fh.fileno()).st_size
                    if size:
                        fh.seek(size - 1)
                        if fh.read(1) != b"\n":
                            fh.seek(0)
                            self._cut(fh, fh.read().rfind(b"\n") + 1)
                    line = f"veto {digest} {action_id}\n".encode("ascii")
                    if fh.write(line) != len(line):
                        raise OSError("the veto ledger took part of a line")
                    os.fsync(fh.fileno())
            self._keys.add(key)

    def __contains__(self, key) -> bool:
        if type(key) is not tuple or len(key) != 2 or any(type(part) is not str for part in key):
            return False
        with self._lock:
            return key in self._keys


class _Surface:
    __slots__ = ("surface_id", "doc", "digest", "run_id", "human", "lifecycle", "rev", "leaves",
                 "controls", "control_by_action", "buttons", "host_local", "bindings", "grant",
                 "pins", "history", "undone", "holds", "written")

    def __init__(self, surface_id, doc, digest, run_id, human, grant, bindings):
        self.surface_id = surface_id
        self.doc = doc
        self.digest = digest
        self.run_id = run_id
        self.human = human
        self.lifecycle = ACTIVE
        self.rev = 1
        self.controls = {}
        self.control_by_action = {}
        self.buttons = set()
        self.host_local = set()
        for w in doc["widgets"]:
            if w["type"] == "DiffAndFormCard":
                for c in w["controls"]:
                    self.controls[c["id"]] = c
                    self.control_by_action[c["action_id"]] = c
                self.buttons.update(b["action_id"] for b in w["actions"])
            elif w["type"] == "ComparisonTable":
                self.host_local.update(c["action_id"] for c in w["columns"])
            elif w["type"] == "CitationCard":
                self.host_local.add(w["action_id"])
        self.leaves = {cid: c["value"] for cid, c in self.controls.items()}
        self.bindings = bindings
        self.grant = grant
        self.pins = {}
        self.history = deque(maxlen=HISTORY_MAX)
        self.undone = set()
        self.holds = {}
        # The history entry of each leaf's last write; a leaf absent here holds its admitted value.
        self.written = {}


@dataclass(frozen=True, slots=True)
class _Ticket:
    surface_id: str
    action_id: str
    state_rev: int
    workspace_tree_epoch: int
    epoch: int
    lines: tuple
    scope: tuple
    approved_until: float | None


def _operate_reply(status, state_rev=None, conflict=None, ticket=None, lines=None):
    return {"status": status, "state_rev": state_rev, "conflict": conflict, "ticket": ticket,
            "lines": lines}
