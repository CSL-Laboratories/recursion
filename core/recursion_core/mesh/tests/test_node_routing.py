"""Node enrollment, placement, Stop fence and failover: at most one node may answer for a lease."""

from __future__ import annotations

import io
import json
import threading
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from unittest.mock import patch

from recursion_core import mesh
from recursion_core.mesh import E_MESH_PQ_DEGRADED, E_RSL_FENCE_STALE, MeshError
from recursion_core.mesh import node_routing as nr
from recursion_core.mesh.node_routing import NodeDirectory, NodeProfile, TaskPlacementRouter, TaskRequirements
from recursion_core.mesh.pq_transport import PqTransportSession, QuicHandshake, RosenpassStatus
from recursion_core.mesh.storm_rsl import InMemoryEtcdCas, RslRefFence

STRICT = RosenpassStatus(active=True, mode="strict", psk_age_s=1.0, rotation_interval_s=120.0, wireguard_pq=True)
HYBRID = QuicHandshake(iroh_version="1.7.0", key_exchange_group="X25519MLKEM768", peer_key_hex="")
ANY = TaskRequirements()
THREADS = 12


def key(number: int) -> str:
    return f"{number:064x}"


def node(name: str, number: int, **changes) -> NodeProfile:
    return NodeProfile(**{"node_id": name, "peer_key_hex": key(number), "system": "linux", "arch": "x86_64",
                          "slots": 2, **changes})


def tunnel(peer_key: str) -> PqTransportSession:
    session = PqTransportSession("peer", peer_key)
    session.complete_pq_handshake(STRICT, replace(HYBRID, peer_key_hex=peer_key))
    return session


def race(call) -> list:
    barrier, results = threading.Barrier(THREADS), []

    def work() -> None:
        barrier.wait(30)
        try:
            results.append(call())
        except MeshError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=work) for _ in range(THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    return results


class RoutingCase(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryEtcdCas()
        self.make()

    def make(self, **settings) -> None:
        self.fence = RslRefFence(self.store, ref_key=nr.NODE_REF_KEY)
        self.book = NodeDirectory(rsl_fence=self.fence, **settings)
        self.router = TaskPlacementRouter(self.book, lease_ttl_s=100.0)

    def enroll(self, profile: NodeProfile, epoch: int = 1, *, now: float = 0.0, session=None, entry=None) -> object:
        session = tunnel(profile.peer_key_hex) if session is None else session
        entry = nr.enrollment_entry(self.fence, profile, epoch) if entry is None else entry
        seen = self.store.mod_revision(nr.NODE_REF_KEY)
        self.book.enroll(profile, session, seen_rev=seen, rsl_entry=entry, now_s=now)
        return session

    def refused(self, code: str, call, *args, **kwargs) -> MeshError:
        with self.assertRaises(nr.NodeRoutingError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)
        return caught.exception


class DirectoryTests(RoutingCase):
    def test_enrollment_needs_an_open_tunnel_to_the_profiles_own_key(self) -> None:
        profile = node("a", 1)
        degraded = tunnel(key(1))
        with self.assertRaises(MeshError):
            degraded.check_rosenpass_watchdog(replace(STRICT, active=False))
        for session in (PqTransportSession("peer", key(1)), degraded, tunnel(key(2)), object()):
            with self.subTest(session=session):
                self.refused(nr.E_NODE_PQ_UNVERIFIED, self.enroll, profile, session=session)
        self.assertEqual(self.fence.rsl_entries, ())
        self.refused(nr.E_NODE_UNENROLLED, self.router.place, ANY, now_s=0)
        self.enroll(profile)
        self.refused(nr.E_NODE_PQ_UNVERIFIED, self.enroll, node("b", 1), 2)  # one machine under two names

    def test_enrollment_needs_the_next_rsl_entry_naming_this_profile(self) -> None:
        profile = node("a", 1, capabilities=("gpu", "cuda"))
        good = nr.enrollment_entry(self.fence, profile, 1)
        self.assertEqual(profile.digest(), replace(profile, capabilities=("cuda", "gpu")).digest())
        for change in ({"target_oid": replace(profile, slots=3).digest()}, {"seq": 2}, {"prev_digest": b"\1" * 32},
                       {"ref_name_hash": bytes(32)}):
            with self.subTest(change=change):
                self.refused(nr.E_NODE_RSL_MISMATCH, self.enroll, profile, entry=replace(good, **change))
        error = self.refused(nr.E_NODE_RSL_MISMATCH, self.book.enroll, profile, tunnel(key(1)), seen_rev=0,
                             rsl_entry=good, now_s=0, mtls_verified=False)
        self.assertEqual(error.__cause__.code, E_RSL_FENCE_STALE)
        self.enroll(profile, entry=good)
        again = replace(good, target_oid=node("b", 2).digest())
        self.refused(nr.E_NODE_RSL_MISMATCH, self.enroll, node("b", 2), entry=again)
        self.refused(nr.E_NODE_LEASE_STALE, self.enroll, profile, entry=good)
        self.assertEqual(len(self.fence.rsl_entries), 1)

    def test_a_late_heartbeat_is_refused_until_a_higher_epoch_enrolls_the_node(self) -> None:
        self.enroll(node("a", 1), 3)
        self.book.heartbeat("a", 3, now_s=29.9)
        self.router.place(ANY, now_s=59.8)
        self.refused(nr.E_NODE_UNENROLLED, self.book.heartbeat, "b", 3, now_s=40)
        for epoch in (2, 4, True, "3"):
            self.refused(nr.E_NODE_LEASE_STALE, self.book.heartbeat, "a", epoch, now_s=40)
        self.refused(nr.E_NODE_LEASE_STALE, self.router.place, ANY, now_s=59.9)
        self.refused(nr.E_NODE_LEASE_STALE, self.book.heartbeat, "a", 3, now_s=59.9)
        self.refused(nr.E_NODE_LEASE_STALE, self.book.heartbeat, "a", 3, now_s=30)  # an earlier time changes nothing
        self.refused(nr.E_NODE_LEASE_STALE, self.enroll, node("a", 1), 3, now=60)
        self.enroll(node("a", 1), 4, now=60)
        self.book.heartbeat("a", 4, now_s=61)
        with self.assertRaises(ValueError):
            self.book.heartbeat("a", 4, now_s=float("nan"))

    def test_a_node_whose_tunnel_closes_is_refused_at_once(self) -> None:
        session = self.enroll(node("a", 1))
        lease = self.router.place(ANY, now_s=0)
        with self.assertRaises(MeshError):
            session.check_rosenpass_watchdog(replace(STRICT, mode="permissive"))
        self.refused(nr.E_NODE_PQ_UNVERIFIED, self.book.heartbeat, "a", 1, now_s=1)
        self.refused(nr.E_NODE_PQ_UNVERIFIED, self.router.place, ANY, now_s=1)
        self.refused(nr.E_NODE_PQ_UNVERIFIED, self.router.check, lease, now_s=1)

    def test_a_stop_ends_the_nodes_leases_and_only_a_higher_epoch_lifts_it(self) -> None:
        self.enroll(node("a", 1))
        lease = self.router.place(ANY, now_s=0)
        self.refused(nr.E_NODE_UNENROLLED, self.book.fence_stop, "b", 1)
        self.refused(nr.E_NODE_LEASE_STALE, self.book.fence_stop, "a", 2)
        self.assertEqual(self.book.fence_stop("a", 1), (lease,))
        self.refused(nr.E_NODE_STOP_FENCED, self.book.fence_stop, "a", 1)
        self.refused(nr.E_NODE_STOP_FENCED, self.book.heartbeat, "a", 1, now_s=1)
        self.refused(nr.E_NODE_STOP_FENCED, self.router.place, ANY, now_s=1)
        self.refused(nr.E_NODE_STOP_FENCED, self.router.check, lease, now_s=1)
        self.enroll(node("a", 1), 2, now=2)
        self.refused(nr.E_NODE_LEASE_STALE, self.router.check, lease, now_s=2)  # its epoch is over for good
        self.book.fence_stop("a", 2)

    def test_a_stop_during_the_commit_wins_and_is_not_delayed_by_it(self) -> None:
        for known, stopped in ((False, False), (True, False), (True, True)):
            with self.subTest(known=known, stopped=stopped):
                self.setUp()
                if known:
                    self.enroll(node("a", 1))
                if stopped:
                    self.book.fence_stop("a", 1)
                commit = self.store.compare_and_swap

                def stop_then_commit(*args, **kwargs):
                    self.assertFalse(self.book._lock.locked())
                    try:
                        self.book.fence_stop("a", 1)
                    except nr.NodeRoutingError as exc:
                        self.assertEqual((stopped, exc.code), (True, nr.E_NODE_STOP_FENCED))
                    return commit(*args, **kwargs)

                with patch.object(self.store, "compare_and_swap", side_effect=stop_then_commit):
                    self.refused(nr.E_NODE_STOP_FENCED, self.enroll, node("a", 1), 2)
                self.refused(nr.E_NODE_STOP_FENCED if known else nr.E_NODE_UNENROLLED, self.router.place, ANY, now_s=0)
                self.enroll(node("a", 1), 3)
                self.router.place(ANY, now_s=0)

    def test_a_full_directory_drops_only_an_idle_dead_node(self) -> None:
        self.make(max_nodes=2)
        self.enroll(node("a", 1), 5)
        self.enroll(node("b", 2), 5)
        self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.enroll, node("c", 3), 6)
        self.book.fence_stop("a", 5)
        self.refused(nr.E_NODE_LEASE_STALE, self.enroll, node("c", 3), 5)
        self.enroll(node("c", 3), 6)
        self.refused(nr.E_NODE_UNENROLLED, self.book.heartbeat, "a", 5, now_s=0)
        self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.enroll, node("a", 1), 7)

    def test_settings_and_profiles_are_checked(self) -> None:
        for change in ({"node_id": "A"}, {"node_id": ""}, {"peer_key_hex": "ab"}, {"system": "beos"}, {"arch": "x 86"},
                       {"slots": 0}, {"slots": True}, {"zdr": 1}, {"capabilities": ["gpu"]},
                       {"capabilities": ("a", "a")}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                node(**{"name": "a", "number": 1, **change})
        for settings in ({"max_nodes": 0}, {"heartbeat_ttl_s": 0}, {"heartbeat_ttl_s": float("inf")}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                NodeDirectory(rsl_fence=self.fence, **settings)


class PlacementTests(RoutingCase):
    def test_every_requirement_selects_and_ties_go_to_the_lower_node_id(self) -> None:
        self.enroll(node("plain", 1))
        self.enroll(node("full", 2, system="win32", arch="arm64", free_threaded=True, zdr=True, offline=True,
                         capabilities=("gpu", "docker")))
        for need in ({"system": "win32"}, {"arch": "arm64"}, {"free_threaded": True}, {"zdr": True}, {"offline": True},
                     {"capabilities": ("gpu",)}):
            with self.subTest(need=need):
                lease = self.router.place(TaskRequirements(**need), now_s=0)
                self.assertEqual(lease.node_id, "full")
                self.assertTrue(self.router.release(lease))
        for need in ({"system": "darwin"}, {"system": "linux", "zdr": True}, {"capabilities": ("gpu", "tpu")}):
            self.refused(nr.E_NODE_CAPABILITY_MISMATCH, self.router.place, TaskRequirements(**need), now_s=0)
        leases = [self.router.place(ANY, now_s=0) for _ in range(4)]
        self.assertEqual([lease.node_id for lease in leases], ["full", "plain", "full", "plain"])
        self.assertEqual(leases, sorted(leases, key=lambda lease: (lease.lease_id, lease.epoch)))
        self.assertEqual(len({lease.epoch for lease in leases}), 4)
        self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.router.place, ANY, now_s=0)
        self.assertTrue(self.router.release(leases[3]))
        self.assertFalse(self.router.release(leases[3]))
        self.assertEqual(self.router.place(ANY, now_s=0).node_id, "plain")

    def test_a_lease_ends_at_its_time_and_frees_its_slot(self) -> None:
        self.make(heartbeat_ttl_s=1000.0)
        self.enroll(node("a", 1, slots=1))
        lease = self.router.place(ANY, now_s=5)
        self.assertEqual(lease.expires_at_s, 105)
        self.router.check(lease, now_s=104.9)
        self.refused(nr.E_NODE_LEASE_STALE, self.router.check, replace(lease, expires_at_s=900.0), now_s=104.9)
        self.refused(nr.E_NODE_LEASE_STALE, self.router.check, lease, now_s=105)
        with patch.object(nr, "MAX_LEASES", 1):
            self.router.place(ANY, now_s=105)
            self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.router.place, ANY, now_s=105)

    def test_failover_fences_the_old_holder_before_it_places_again(self) -> None:
        for name, number in (("a", 1), ("b", 2), ("c", 3)):
            self.enroll(node(name, number))
        old = self.router.place(ANY, now_s=0)
        self.book.fence_stop("b", 1)
        new = self.router.failover(old.lease_id, reason="node_lost", now_s=1)
        self.assertEqual((old.node_id, new.node_id, new.lease_id), ("a", "c", old.lease_id))
        self.assertGreater(new.epoch, old.epoch)
        self.assertEqual(new.failover_reason, "node_lost")
        self.router.check(new, now_s=1)
        self.refused(nr.E_NODE_LEASE_STALE, self.router.check, old, now_s=1)
        self.assertFalse(self.router.release(old))
        self.refused(nr.E_NODE_LEASE_STALE, self.router.failover, old.lease_id, reason="node_lost", now_s=1,
                     expected_epoch=old.epoch)
        self.refused(nr.E_NODE_LEASE_STALE, self.router.failover, "lease-none", reason="node_lost", now_s=1)

    def test_a_failover_with_no_other_node_leaves_no_holder(self) -> None:
        self.enroll(node("a", 1))
        old = self.router.place(ANY, now_s=0)
        for _ in range(2):  # the fenced node is not chosen again at the same epoch
            self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.router.failover, old.lease_id, reason="node_lost", now_s=1)
            self.refused(nr.E_NODE_LEASE_STALE, self.router.check, old, now_s=1)
        self.enroll(node("a", 1), 2, now=2)
        new = self.router.failover(old.lease_id, reason="node_lost", now_s=2)
        self.assertEqual((new.node_id, new.node_epoch), ("a", 2))
        self.refused(nr.E_NODE_LEASE_STALE, self.router.check, old, now_s=2)

    def test_a_full_lease_table_keeps_a_pending_failover_until_it_expires(self) -> None:
        self.make(heartbeat_ttl_s=1000.0)
        gpu = TaskRequirements(capabilities=("gpu",))
        with patch.object(nr, "MAX_LEASES", 1):
            self.enroll(node("a", 1, capabilities=("gpu",)))
            self.enroll(node("b", 2))  # room for an unrelated task, and never for the gpu one
            old = self.router.place(gpu, now_s=0)
            self.book.fence_stop("a", 1)
            self.refused(nr.E_NODE_LEASE_STALE, self.router.failover, "lease-none", reason="node_lost", now_s=1)
            self.refused(nr.E_NODE_STOP_FENCED, self.router.failover, old.lease_id, reason="node_lost", now_s=1)
            self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.router.place, ANY, now_s=2)
            self.enroll(node("c", 3, capabilities=("gpu",)), now=3)
            new = self.router.failover(old.lease_id, reason="node_lost", now_s=3)
            self.assertEqual((new.node_id, new.lease_id), ("c", old.lease_id))
            self.router.check(new, now_s=3)
            self.assertTrue(self.router.release(new))  # a released lease leaves its place at once
            lost = self.router.place(gpu, now_s=4)
            self.book.fence_stop("c", 1)
            self.refused(nr.E_NODE_STOP_FENCED, self.router.failover, lost.lease_id, reason="node_lost", now_s=5)
            self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.router.place, ANY, now_s=103.9)
            self.assertEqual(self.router.place(ANY, now_s=104).node_id, "b")  # an expired one is dropped
            self.refused(nr.E_NODE_LEASE_STALE, self.router.failover, lost.lease_id, reason="node_lost", now_s=104)

    def test_a_full_lease_table_keeps_a_stopped_nodes_lease_for_its_failover(self) -> None:
        self.enroll(node("a", 1))
        self.enroll(node("b", 2))
        old = self.router.place(ANY, now_s=0)
        self.assertEqual(self.book.fence_stop("a", 1), (old,))
        with patch.object(nr, "MAX_LEASES", 1):
            self.refused(nr.E_NODE_CAPACITY_EXCEEDED, self.router.place, ANY, now_s=1)
            self.assertEqual(self.router.failover(old.lease_id, reason="node_lost", now_s=1).node_id, "b")

    def test_racing_observers_of_one_failure_move_the_lease_once(self) -> None:
        for name, number in (("a", 1), ("b", 2), ("c", 3)):
            self.enroll(node(name, number, slots=100))
        for _ in range(20):
            old = self.router.place(ANY, now_s=0)
            results = race(lambda: self.router.failover(old.lease_id, reason="node_lost", now_s=1,
                                                        expected_epoch=old.epoch))
            moved = [result for result in results if not isinstance(result, str)]
            self.assertEqual((len(moved), results.count(nr.E_NODE_LEASE_STALE)), (1, THREADS - 1))
            self.router.check(moved[0], now_s=1)

    def test_racing_placements_from_two_routers_never_pass_the_slots(self) -> None:
        self.enroll(node("a", 1, slots=3))
        self.enroll(node("b", 2, slots=3))
        routers = [self.router, TaskPlacementRouter(self.book)] * THREADS
        results = race(lambda: routers.pop().place(ANY, now_s=0))
        leases = [result for result in results if not isinstance(result, str)]
        self.assertEqual(sorted(lease.node_id for lease in leases), ["a"] * 3 + ["b"] * 3)
        self.assertEqual(len({(lease.lease_id, lease.epoch) for lease in leases}), 6)
        self.assertEqual(results.count(nr.E_NODE_CAPACITY_EXCEEDED), THREADS - 6)


class NodeRouteCommandTests(unittest.TestCase):
    def run_cli(self, doc) -> tuple[int, dict]:
        raw = io.TextIOWrapper(io.BytesIO(json.dumps(doc).encode("utf-8")), encoding="utf-8")
        with patch("sys.stdin", raw), redirect_stdout(io.StringIO()) as output:
            code = mesh.cli_main(["node-route", "-"])
        return code, json.loads(output.getvalue())

    def document(self, **changes) -> dict:
        nodes = [{"profile": {**asdict(node(name, number)), "capabilities": ["gpu"]}, "epoch": 1,
                  "rosenpass": asdict(STRICT), "quic": asdict(replace(HYBRID, peer_key_hex=key(number)))}
                 for name, number in (("a", 1), ("b", 2))]
        return {"mtls_verified": True, "now_s": 10, "nodes": nodes, "task": {"capabilities": ["gpu"]}, **changes}

    def test_the_command_places_and_fails_over(self) -> None:
        code, out = self.run_cli(self.document(failover_reason="node_lost"))
        self.assertEqual((code, out["ok"], out["dry_run"], out["nodes"]), (0, True, True, 2))
        self.assertEqual((out["lease"]["node_id"], out["failover"]["node_id"]), ("a", "b"))
        self.assertEqual(self.run_cli(self.document(stopped=["a"]))[1]["lease"]["node_id"], "b")

    def test_the_command_reports_typed_refusals(self) -> None:
        degraded = self.document()
        degraded["nodes"][1]["rosenpass"]["active"] = False
        for doc, code in ((self.document(mtls_verified=False), nr.E_NODE_RSL_MISMATCH), (degraded, E_MESH_PQ_DEGRADED),
                          (self.document(nodes=[]), nr.E_NODE_UNENROLLED),
                          (self.document(stopped=["a", "b"]), nr.E_NODE_STOP_FENCED),
                          (self.document(stopped=["z"]), nr.E_NODE_UNENROLLED),
                          (self.document(task={"zdr": True}), nr.E_NODE_CAPABILITY_MISMATCH)):
            with self.subTest(code=code):
                self.assertEqual([self.run_cli(doc)[0], self.run_cli(doc)[1]["code"]], [1, code])
        for doc in ({}, self.document(task={"zdr": 1}), self.document(now_s="10"), self.document(task={"speed": 1})):
            self.assertEqual((self.run_cli(doc)[0], self.run_cli(doc)[1]["code"]), (2, "E_MESH_CLI_USAGE"))


if __name__ == "__main__":
    unittest.main()
