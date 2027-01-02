"""Which enrolled node runs a task, and which one alone may still answer for it.

``NodeDirectory`` holds the nodes. A node is enrolled only over an open post-quantum tunnel to the key its
profile names, and only by an entry appended to the directory's RSL ref whose target is that profile. It
then has to send heartbeats. One that is late, stopped or off its tunnel is refused until it is enrolled
again at a higher epoch.

``TaskPlacementRouter`` places a task on the matching node with the fewest leases, ties broken by node id.
The result is a ``PlacementLease`` with an epoch that only grows. At any time a lease id has at most one
holder. ``failover`` takes the lease from the old holder before it looks for a new one, so if no node is
left the lease has no holder. ``check`` refuses every earlier holder. It is the call to make before the
result of a task is used: this module cannot end a process on a machine it can no longer reach.

All nodes and leases of a directory are decided under one lock, also with several routers on it. The RSL
append, which may reach a remote store, runs outside that lock so that it never delays a Stop. Times are
seconds on one monotonic clock of the caller; a time earlier than one already seen counts as the later one.
State is in memory only: after a restart every node is enrolled again and no earlier lease is valid.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict, dataclass

from . import MeshError, _bools, _typed
from .pq_transport import PqTransportSession, QuicHandshake, RosenpassStatus, _canonical_key, _finite
from .storm_rsl import InMemoryEtcdCas, RslEntry, RslRefFence, rsl_entry_digest

E_NODE_UNENROLLED = "E_NODE_UNENROLLED"
E_NODE_PQ_UNVERIFIED = "E_NODE_PQ_UNVERIFIED"
E_NODE_LEASE_STALE = "E_NODE_LEASE_STALE"
E_NODE_CAPABILITY_MISMATCH = "E_NODE_CAPABILITY_MISMATCH"
E_NODE_STOP_FENCED = "E_NODE_STOP_FENCED"
E_NODE_CAPACITY_EXCEEDED = "E_NODE_CAPACITY_EXCEEDED"
E_NODE_RSL_MISMATCH = "E_NODE_RSL_MISMATCH"

NODE_REF_KEY = "refs/recursion/mesh/nodes"
NODE_SYSTEMS = ("linux", "darwin", "win32")
MAX_NODE_SLOTS = 1024
MAX_LEASES = 4096
_PROFILE_DOMAIN = b"csl.mesh-node.v1\x00"
_NODE_ID = re.compile(r"[a-z0-9](?:[a-z0-9_.-]{0,62}[a-z0-9])?")
_WORD = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_MAX_CAPABILITIES = 64


class NodeRoutingError(MeshError):
    """A refused enrollment, heartbeat or placement. Its codes are local to this module."""


def _word(value: object, pattern: re.Pattern[str], name: str) -> None:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise ValueError(f"invalid {name}")


def _capabilities(value: object) -> None:
    if type(value) is not tuple or len(value) > _MAX_CAPABILITIES:
        raise ValueError("capabilities must be a bounded tuple")
    for item in value:
        _word(item, _WORD, "capability")
    if len(set(value)) != len(value):
        raise ValueError("duplicate capability")


def _flags(obj: object, *names: str) -> None:
    for name in names:
        _typed(getattr(obj, name), bool)


@dataclass(frozen=True)
class NodeProfile:
    """What a node is. ``free_threaded`` says it runs CPython 3.14t; ``zdr`` that it keeps no data."""

    node_id: str
    peer_key_hex: str
    system: str
    arch: str
    slots: int
    free_threaded: bool = False
    zdr: bool = False
    offline: bool = False
    capabilities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _word(self.node_id, _NODE_ID, "node id")
        if not _canonical_key(self.peer_key_hex):
            raise ValueError("invalid peer key")
        if type(self.system) is not str or self.system not in NODE_SYSTEMS:
            raise ValueError("invalid system")
        _word(self.arch, _WORD, "arch")
        if type(self.slots) is not int or not 1 <= self.slots <= MAX_NODE_SLOTS:
            raise ValueError("invalid slots")
        _flags(self, "free_threaded", "zdr", "offline")
        _capabilities(self.capabilities)

    def digest(self) -> bytes:
        """The RSL target of this profile. The order its capabilities are listed in does not count."""
        doc = {**asdict(self), "capabilities": sorted(self.capabilities)}
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(_PROFILE_DOMAIN + raw.encode("ascii")).digest()


@dataclass(frozen=True)
class TaskRequirements:
    """What a task needs. ``None`` takes any value; a flag left ``False`` also takes a node that has it."""

    system: str | None = None
    arch: str | None = None
    free_threaded: bool = False
    zdr: bool = False
    offline: bool = False
    capabilities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.system is not None and (type(self.system) is not str or self.system not in NODE_SYSTEMS):
            raise ValueError("invalid system")
        if self.arch is not None:
            _word(self.arch, _WORD, "arch")
        _flags(self, "free_threaded", "zdr", "offline")
        _capabilities(self.capabilities)

    def met_by(self, node: NodeProfile) -> bool:
        return (self.system in (None, node.system) and self.arch in (None, node.arch)
                and (node.free_threaded or not self.free_threaded) and (node.zdr or not self.zdr)
                and (node.offline or not self.offline) and set(self.capabilities) <= set(node.capabilities))


@dataclass(frozen=True)
class PlacementLease:
    """The right of one node, at one epoch, to answer for one task until ``expires_at_s``."""

    lease_id: str
    node_id: str
    node_epoch: int
    epoch: int
    expires_at_s: float
    failover_reason: str = ""


@dataclass
class _Node:
    profile: NodeProfile
    session: PqTransportSession
    epoch: int
    seen_at: float
    stopped: bool = False


@dataclass
class _Placed:
    """``lease`` is the latest one minted for this id; ``held`` is false from its fencing to the next one."""

    task: TaskRequirements
    ttl_s: float
    lease: PlacementLease
    held: bool = True


def _pq_open(profile: NodeProfile, session: object) -> bool:
    if not isinstance(session, PqTransportSession) or session.tunnel_open is not True:
        return False
    pinned = session.expected_peer_key_hex
    return _canonical_key(pinned) and hmac.compare_digest(pinned, profile.peer_key_hex)


def enrollment_entry(fence: RslRefFence, profile: NodeProfile, epoch: int) -> RslEntry:
    """The entry that would enroll ``profile`` as the next one of ``fence``."""
    entries = fence.rsl_entries
    last = entries[-1] if entries else None
    return RslEntry(1 if last is None else last.seq + 1, epoch, hashlib.sha256(NODE_REF_KEY.encode("ascii")).digest(),
                    profile.digest(), bytes(32) if last is None else rsl_entry_digest(last))


class NodeDirectory:
    """The enrolled nodes and their leases. ``rsl_fence`` is the fence of ``NODE_REF_KEY``."""

    def __init__(self, *, rsl_fence: RslRefFence, max_nodes: int = 256, heartbeat_ttl_s: float = 30.0) -> None:
        if not isinstance(rsl_fence, RslRefFence):
            raise ValueError("a directory needs an RslRefFence")
        if type(max_nodes) is not int or max_nodes < 1:
            raise ValueError("max_nodes must be a positive whole number")
        if not _finite(heartbeat_ttl_s) or heartbeat_ttl_s <= 0:
            raise ValueError("heartbeat_ttl_s must be finite and positive")
        self._fence, self._max_nodes, self._ttl_s = rsl_fence, max_nodes, heartbeat_ttl_s
        self._lock = threading.Lock()
        self._nodes: dict[str, _Node] = {}
        self._enrolling: dict[str, str] = {}  # node id to peer key, while the RSL append is under way
        self._stopped_enrolling: set[str] = set()  # of those, the ones a Stop arrived for
        self._dropped_epoch = -1  # the highest epoch of a node dropped to make room
        self._now = float("-inf")
        self._leases: dict[str, _Placed] = {}
        self._epoch = self._lease_count = 0

    # The methods below whose name starts with "_" are called with the lock held.
    def _tick(self, now_s: float) -> float:
        if not _finite(now_s):
            raise ValueError("now_s must be a finite number")
        self._now = max(self._now, now_s)
        return self._now

    def _node(self, node_id: object) -> _Node:
        node = self._nodes.get(node_id) if type(node_id) is str else None
        if node is None:
            raise NodeRoutingError(E_NODE_UNENROLLED, "unknown node")
        return node

    def _unhealthy(self, node: _Node, now: float) -> str | None:
        if node.stopped:
            return E_NODE_STOP_FENCED
        if not _pq_open(node.profile, node.session):
            return E_NODE_PQ_UNVERIFIED
        return E_NODE_LEASE_STALE if now - node.seen_at >= self._ttl_s else None

    def _live(self, placed: _Placed, now: float) -> bool:
        node = self._nodes.get(placed.lease.node_id)
        return (placed.held and now < placed.lease.expires_at_s
                and node is not None and not node.stopped and node.epoch == placed.lease.node_epoch)

    def _active(self, now: float) -> Counter[str]:
        return Counter(placed.lease.node_id for placed in self._leases.values() if self._live(placed, now))

    def _reserve(self, profile: NodeProfile, epoch: int, now: float) -> None:
        """Check an enrollment against the directory and keep its place while the RSL append runs."""
        known, drop = self._nodes.get(profile.node_id), None
        if profile.node_id in self._enrolling:
            raise NodeRoutingError(E_NODE_RSL_MISMATCH, "the node is being enrolled")
        if (profile.peer_key_hex in self._enrolling.values()
                or any(node.profile.peer_key_hex == profile.peer_key_hex
                       for node_id, node in self._nodes.items() if node_id != profile.node_id)):
            raise NodeRoutingError(E_NODE_PQ_UNVERIFIED, "the peer key belongs to another node")
        above = self._dropped_epoch if known is None else known.epoch
        new = sum(node_id not in self._nodes for node_id in self._enrolling)
        if known is None and len(self._nodes) + new >= self._max_nodes:
            busy = self._active(now)
            drop = next((node_id for node_id, node in sorted(self._nodes.items()) if not busy[node_id]
                         and node_id not in self._enrolling and self._unhealthy(node, now) is not None), None)
            if drop is None:
                raise NodeRoutingError(E_NODE_CAPACITY_EXCEEDED, "directory full")
            above = max(above, self._nodes[drop].epoch)
        if epoch <= above:
            raise NodeRoutingError(E_NODE_LEASE_STALE, "enrollment needs a higher epoch")
        if drop is not None:
            del self._nodes[drop]
            self._dropped_epoch = above
        self._enrolling[profile.node_id] = profile.peer_key_hex

    def enroll(self, profile: NodeProfile, pq_session: PqTransportSession, *, seen_rev: int, rsl_entry: RslEntry,
               now_s: float, mtls_verified: bool = True) -> int:
        """Admit ``profile`` once ``rsl_entry`` is committed after store revision ``seen_rev``; returns the revision.

        A known node is enrolled again only at a higher epoch, which ends its earlier leases; the ref itself
        refuses an epoch below its last entry's, whichever node that was for. A Stop that arrives while the
        entry is being committed wins: the node is not admitted."""
        if type(profile) is not NodeProfile or type(rsl_entry) is not RslEntry:
            raise ValueError("enrollment takes a NodeProfile and an RslEntry")
        if not _pq_open(profile, pq_session):
            raise NodeRoutingError(E_NODE_PQ_UNVERIFIED, "no open tunnel to the profile's key")
        if type(rsl_entry.epoch) is not int or rsl_entry.target_oid != profile.digest():
            raise NodeRoutingError(E_NODE_RSL_MISMATCH, "the entry does not name this profile")
        with self._lock:
            now = self._tick(now_s)
            self._reserve(profile, rsl_entry.epoch, now)
        try:
            try:
                revision, _ = self._fence.append_ref_update(NODE_REF_KEY, seen_rev, rsl_entry,
                                                            mtls_verified=mtls_verified)
            except MeshError as exc:
                raise NodeRoutingError(E_NODE_RSL_MISMATCH, exc.detail) from exc
            with self._lock:
                if profile.node_id in self._stopped_enrolling:
                    raise NodeRoutingError(E_NODE_STOP_FENCED, "stopped during enrollment")
                if not _pq_open(profile, pq_session):
                    raise NodeRoutingError(E_NODE_PQ_UNVERIFIED, "the tunnel closed during enrollment")
                # Dated from before the append: a slow store leaves the node less time, never more.
                self._nodes[profile.node_id] = _Node(profile, pq_session, rsl_entry.epoch, now)
            return revision
        finally:
            with self._lock:
                del self._enrolling[profile.node_id]
                self._stopped_enrolling.discard(profile.node_id)

    def heartbeat(self, node_id: str, epoch: int, *, now_s: float) -> None:
        """Renew a healthy node. A late one is refused: its leases may already be with another node."""
        with self._lock:
            now, node = self._tick(now_s), self._node(node_id)
            if type(epoch) is not int or epoch != node.epoch:
                raise NodeRoutingError(E_NODE_LEASE_STALE, "not the node's current epoch")
            code = self._unhealthy(node, now)
            if code is not None:
                raise NodeRoutingError(code, "enroll the node again")
            node.seen_at = now

    def fence_stop(self, node_id: str, epoch: int) -> tuple[PlacementLease, ...]:
        """Stop a node at its current epoch, also a late or disconnected one; returns the leases it held.

        It also ends an enrollment of that node that is under way, whether the node is new, live or stopped."""
        with self._lock:
            if type(node_id) is str and node_id in self._enrolling and node_id not in self._nodes:
                self._stopped_enrolling.add(node_id)
                return ()
            node = self._node(node_id)
            if type(epoch) is not int or epoch != node.epoch:
                raise NodeRoutingError(E_NODE_LEASE_STALE, "not the node's current epoch")
            if node_id in self._enrolling:
                self._stopped_enrolling.add(node_id)
            if node.stopped:
                raise NodeRoutingError(E_NODE_STOP_FENCED, "already stopped")
            node.stopped = True
            return tuple(placed.lease for placed in self._leases.values() if placed.held
                         and placed.lease.node_id == node_id and placed.lease.node_epoch == epoch)


class TaskPlacementRouter:
    """Places tasks on the nodes of ``directory``. Every decision is made under the directory's lock."""

    def __init__(self, directory: NodeDirectory, *, lease_ttl_s: float = 300.0) -> None:
        if not isinstance(directory, NodeDirectory):
            raise ValueError("a router needs a NodeDirectory")
        if not _finite(lease_ttl_s) or lease_ttl_s <= 0:
            raise ValueError("lease_ttl_s must be finite and positive")
        self._dir, self._ttl_s = directory, lease_ttl_s

    def _mint(self, lease_id: str, task: TaskRequirements, ttl_s: float, now: float, *,
              fenced: tuple[str, int] | None = None, reason: str = "") -> PlacementLease:
        """Choose a node and give it ``lease_id`` at the next epoch. Called with the directory's lock held."""
        book = self._dir
        if not book._nodes:
            raise NodeRoutingError(E_NODE_UNENROLLED, "no node is enrolled")
        matching = [node for _, node in sorted(book._nodes.items()) if task.met_by(node.profile)]
        if not matching:
            raise NodeRoutingError(E_NODE_CAPABILITY_MISMATCH, "no node meets the task")
        codes = [book._unhealthy(node, now) for node in matching]
        healthy = [node for node, code in zip(matching, codes) if code is None]
        if not healthy:
            raise NodeRoutingError(codes[0], "no matching node is healthy")
        active = book._active(now)
        free = [node for node in healthy if active[node.profile.node_id] < node.profile.slots
                and (node.profile.node_id, node.epoch) != fenced]
        if not free:
            raise NodeRoutingError(E_NODE_CAPACITY_EXCEEDED, "no other matching node has a free slot")
        node = min(free, key=lambda item: (active[item.profile.node_id], item.profile.node_id))
        book._epoch += 1
        lease = PlacementLease(lease_id, node.profile.node_id, node.epoch, book._epoch, now + ttl_s, reason)
        book._leases[lease_id] = _Placed(task, ttl_s, lease)
        return lease

    def place(self, task: TaskRequirements, *, now_s: float) -> PlacementLease:
        """Lease the matching node that has the fewest leases, or raise with the reason there is none."""
        if type(task) is not TaskRequirements:
            raise ValueError("a placement takes TaskRequirements")
        book = self._dir
        with book._lock:
            now = book._tick(now_s)
            if len(book._leases) >= MAX_LEASES:
                # Only what has expired: release() deletes its lease itself, so one with time left still names a
                # task, and when its holder is fenced or stopped a later failover needs it to place that task.
                for lease_id in [key for key, placed in book._leases.items() if now >= placed.lease.expires_at_s]:
                    del book._leases[lease_id]
                if len(book._leases) >= MAX_LEASES:
                    raise NodeRoutingError(E_NODE_CAPACITY_EXCEEDED, "too many leases")
            lease = self._mint(f"lease-{book._lease_count + 1:016d}", task, self._ttl_s, now)
            book._lease_count += 1
            return lease

    def check(self, lease: PlacementLease, *, now_s: float) -> None:
        """Raise unless ``lease`` is the current one of its id, in time, on a healthy node."""
        book = self._dir
        with book._lock:
            now = book._tick(now_s)
            placed = book._leases.get(lease.lease_id) if type(lease) is PlacementLease else None
            if placed is None or placed.lease != lease or not placed.held:
                raise NodeRoutingError(E_NODE_LEASE_STALE, "not the current lease")
            code = book._unhealthy(book._node(lease.node_id), now)
            if code is not None:
                raise NodeRoutingError(code, "the lease's node is not healthy")
            if not book._live(placed, now):
                raise NodeRoutingError(E_NODE_LEASE_STALE, "the lease has ended")

    def release(self, lease: PlacementLease) -> bool:
        """End a lease whose task is done. ``False`` when it is not the current one."""
        with self._dir._lock:
            placed = self._dir._leases.get(lease.lease_id) if type(lease) is PlacementLease else None
            if placed is None or placed.lease != lease or not placed.held:
                return False
            del self._dir._leases[lease.lease_id]
            return True

    def failover(self, lease_id: str, *, reason: str, now_s: float,
                 expected_epoch: int | None = None) -> PlacementLease:
        """Fence the lease's holder, then place the task on another node at a higher epoch.

        When this raises for want of a node the old holder stays fenced, and a later call may place the
        task. ``expected_epoch`` refuses a call about an earlier holder, so that two observers of one failure
        move the task once."""
        _word(reason, _WORD, "failover reason")
        book = self._dir
        with book._lock:
            now = book._tick(now_s)
            placed = book._leases.get(lease_id) if type(lease_id) is str else None
            if placed is None or (expected_epoch is not None and (
                    type(expected_epoch) is not int or placed.lease.epoch != expected_epoch)):
                raise NodeRoutingError(E_NODE_LEASE_STALE, "not a current lease")
            placed.held = False
            return self._mint(lease_id, placed.task, placed.ttl_s, now, reason=reason,
                              fenced=(placed.lease.node_id, placed.lease.node_epoch))


def route_document(doc: Mapping[str, object]) -> dict[str, object]:
    """``node-route``: enroll the described nodes in a fresh directory, place one task and show each decision.

    It is a dry run on the caller's own observations. It reaches no node and no store."""
    mtls, now = _typed(doc["mtls_verified"], bool), doc["now_s"]
    fence = RslRefFence(InMemoryEtcdCas(mtls_verified=mtls), ref_key=NODE_REF_KEY)
    directory, revision, epochs = NodeDirectory(rsl_fence=fence), 0, {}
    for item in _typed(doc["nodes"], list):
        fields = dict(_typed(item["profile"], dict))
        fields["capabilities"] = tuple(_typed(fields.get("capabilities", []), list))
        profile = NodeProfile(**fields)
        session = PqTransportSession(profile.node_id, profile.peer_key_hex)
        quic = QuicHandshake(**_bools(item["quic"], "zero_rtt_requested", "zero_rtt_attempted"))
        session.complete_pq_handshake(RosenpassStatus(**_bools(item["rosenpass"], "active", "wireguard_pq")), quic)
        epoch = epochs[profile.node_id] = _typed(item["epoch"], int)
        revision = directory.enroll(profile, session, seen_rev=revision, mtls_verified=mtls, now_s=now,
                                    rsl_entry=enrollment_entry(fence, profile, epoch))
    for node_id in _typed(doc.get("stopped", []), list):
        directory.fence_stop(node_id, epochs.get(_typed(node_id, str), 0))
    task = dict(_typed(doc["task"], dict))
    task["capabilities"] = tuple(_typed(task.get("capabilities", []), list))
    router = TaskPlacementRouter(directory)
    lease = router.place(TaskRequirements(**task), now_s=now)
    out: dict[str, object] = {"ok": True, "dry_run": True, "nodes": len(epochs), "lease": asdict(lease)}
    if doc.get("failover_reason") is not None:
        out["failover"] = asdict(router.failover(lease.lease_id, reason=doc["failover_reason"], now_s=now))
    return out
