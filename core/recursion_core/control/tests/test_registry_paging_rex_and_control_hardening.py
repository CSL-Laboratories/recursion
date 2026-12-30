"""Contract: run pages come from a cached order and are copied outside the registry lock (P2-1); operator rows are
typed by identity (NIT-3); a peer's last failed-token attempt is given out once (NIT-4); an NTFS junction is
refused where a symlink is (NIT-2).

``RECURSION_RUN_BENCH=1`` also times ``list_page`` against the pager it replaced (``replaced_list_page``)."""

from __future__ import annotations

import copy
import errno
import io
import json
import ntpath
import os
import random
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
import weakref
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import credentials as creds
from recursion_core.control import operator_reads
from recursion_core.control import registry as registry_module
from recursion_core.control.credentials import CredentialRefused, CredentialStore, FailedAuthLimit
from recursion_core.control.operator_reads import OperatorReads
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry, StaleGeneration
from recursion_core.control.tests.fakes import make_api, started
from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import observe

JOIN_S = 60.0
WIN = sys.platform == "win32"                    # also under test_simulated_windows.py, on a POSIX host
NATIVE_WIN = WIN and os.path is ntpath


def record(run_id: str, **fields) -> dict:
    return {"run_id": run_id, "tenant": "t", "engine": "codex", "state": "running",
            "cgroup": f"/sys/fs/cgroup/fake/{run_id}", "started_at": 1.5, "stop": None,
            "start_key": {"client_key": f"k-{run_id}", "engine": "codex", "prompt_sha256": "a" * 64},
            "members": [{"member_id": "m1", "pid": 7}], "stop_attestation": None, **fields}


def filled(count: int, seed: int = 7) -> tuple[InMemoryRunRegistry, list[str]]:
    """A registry of ``count`` runs stored in a shuffled order, and their ids in that order."""
    ids = [f"run-{n:06d}" for n in range(count)]
    random.Random(seed).shuffle(ids)
    registry = InMemoryRunRegistry()
    for run_id in ids:
        registry.put(record(run_id))
    return registry, ids


def replaced_list_page(registry: InMemoryRunRegistry, after: str | None, limit: int):
    """``list_page`` as it was at 41c76569: the oracle for its answers, and the benchmark's baseline."""
    with registry._lock:
        if after is not None and after not in registry._runs:
            return False, []
        keys = sorted(registry._runs)
        start = 0 if after is None else keys.index(after) + 1
        return True, [copy.deepcopy(registry._runs[k]) for k in keys[start:start + limit + 1]]


class RunId(str):                               # orders by its number: run-10 comes after run-2
    def __lt__(self, other) -> bool:
        return int(self[4:]) < int(other[4:])


def run_all(case: unittest.TestCase, targets) -> None:
    """Run every target in its own thread from one barrier; an exception in any of them fails the test."""
    barrier, errors = threading.Barrier(len(targets)), []

    def body(target) -> None:
        try:
            barrier.wait(JOIN_S)
            target()
        except BaseException as exc:  # noqa: BLE001 - reported by the test's own thread
            errors.append(exc)

    threads = [threading.Thread(target=body, args=(target,), daemon=True) for target in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_S)
    case.assertEqual([thread for thread in threads if thread.is_alive()], [])
    if errors:
        raise errors[0]


class ListPageTests(unittest.TestCase):
    def assert_pages_match(self, registry: InMemoryRunRegistry) -> None:
        for limit in (-1, 0, 1, 3, 1000):
            for after in [None, "absent", *registry._runs]:
                self.assertEqual(registry.list_page(after, limit), replaced_list_page(registry, after, limit),
                                 (after, limit))
        self.assertEqual(registry.list(), replaced_list_page(registry, None, len(registry._runs))[1])

    def test_every_page_equals_the_replaced_pager_as_runs_come_change_and_go(self) -> None:
        registry = InMemoryRunRegistry()
        self.assert_pages_match(registry)
        for run_id in filled(12)[1]:
            registry.put(record(run_id))
            self.assert_pages_match(registry)       # a run stored after a listing is in the next one, in its place
        stored = registry.get("run-000003")
        stored["engine"] = "claude"
        registry.put(stored)
        self.assertEqual(registry.list_page("run-000002", 1)[1][0]["engine"], "claude")
        registry.join_member("run-000004", 1, "m2", 8)
        registry.reap_orphans(lambda pid: pid != 7)
        self.assert_pages_match(registry)
        del registry._runs["run-000005"]            # not a path the registry has; the cached order notices anyway,
        registry.put(record("run-000005x"))         # also when the number of runs is the one it had
        self.assert_pages_match(registry)
        registry._runs.clear()
        self.assert_pages_match(registry)
        loaded = InMemoryRunRegistry([record("b"), record("a"), record("c")])
        self.assertEqual([run["run_id"] for run in loaded.list()], ["a", "b", "c"])

    def test_the_ids_are_sorted_once_per_new_run_not_once_per_page(self) -> None:
        registry, _ = filled(40)
        with mock.patch.object(registry_module, "sorted", create=True, wraps=sorted) as calls:
            for _ in range(5):
                registry.list_page("run-000010", 3)
                registry.list()
            self.assertEqual(calls.call_count, 1)
            changed = registry.get("run-000001")
            registry.put(changed)                   # the same ids: the order stands
            registry.list_page(None, 3)
            self.assertEqual(calls.call_count, 1)
            registry.put(record("run-000010x"))
            self.assertEqual(registry.list_page("run-000010", 0)[1][0]["run_id"], "run-000010x")
            registry.list()
            self.assertEqual(calls.call_count, 2)

    def test_ids_or_a_cursor_with_their_own_order_page_as_the_replaced_pager_did(self) -> None:
        registry = InMemoryRunRegistry([record(RunId(f"run-{n}")) for n in (10, 1, 2)])
        for _ in range(2):
            for after in ("run-2", RunId("run-2")):
                self.assertEqual([run["run_id"] for run in registry.list_page(after, 2)[1]], ["run-10"])
            self.assert_pages_match(registry)
        plain = InMemoryRunRegistry([record(f"run-{n}") for n in (10, 1, 2)])
        self.assertEqual([run["run_id"] for run in plain.list_page(RunId("run-10"), 2)[1]], ["run-2"])
        plain.put(record(RunId("run-3")))           # one such id among plain ones, after the order was cached
        self.assert_pages_match(plain)

    def test_a_replaced_order_is_freed_by_a_listing_after_it_releases_the_lock(self) -> None:
        for read in (InMemoryRunRegistry.list, lambda registry: registry.list_page("a", 5)):
            registry, freed = InMemoryRunRegistry([record("a")]), []
            registry.list()
            registry._order = type("Watched", (list,), {})(registry._order)     # a list a weakref can name
            weakref.finalize(registry._order, lambda: freed.append(registry._lock.locked()))
            registry.put(record("b"))
            self.assertEqual(freed, [])             # the write does not free it
            read(registry)
            self.assertEqual(freed, [False])

    def test_changing_an_answer_changes_nothing_stored(self) -> None:
        shared = [1]
        registry = InMemoryRunRegistry([record("a"), record("b", note=(1, [2]), left=shared, right=shared)])
        before = copy.deepcopy(registry._runs)
        for read in (registry.list, lambda: registry.list_page(None, 5)[1]):
            runs = read()
            self.assertEqual(runs, [before["a"], before["b"]])
            self.assertIs(runs[1]["left"], runs[1]["right"])    # not plain: copied as deepcopy copies it
            for run in runs:
                run["members"][0]["pid"] = 99
                run["members"].append({"member_id": "x", "pid": 1})
                run["start_key"]["client_key"] = "other"
                run["state"] = "stopped"
                del run["tenant"]
            runs[1]["note"][1].append(3)
            runs[1]["left"].append(3)
            self.assertEqual(registry.list(), [before["a"], before["b"]])

    def test_a_stop_is_stored_while_a_listing_is_still_copying(self) -> None:
        for name in ("list", "list_page"):
            with self.subTest(read=name):
                registry = InMemoryRunRegistry([record("a", members=[]), record("b", members=[])])
                copying, release, answers = threading.Event(), threading.Event(), []
                real_copy = registry_module._copy_record

                def parked(rec):
                    if threading.current_thread() is lister:
                        copying.set()
                        release.wait(JOIN_S)
                    return real_copy(rec)

                read = registry.list if name == "list" else lambda: registry.list_page(None, 5)[1]
                lister = threading.Thread(target=lambda: answers.append(read()), daemon=True)
                with mock.patch.object(registry_module, "_copy_record", parked):
                    lister.start()
                    self.assertTrue(copying.wait(JOIN_S))
                    free = registry._lock.acquire(timeout=5)
                    if free:
                        registry._lock.release()
                        rec = registry.get("a")
                        rec["state"] = "stopped"
                        rec["stop_attestation"] = {
                            "proof": EMPTY, "cgroup": rec["cgroup"], "cgroup_marker": rec["cgroup_marker"],
                            "member_ids": [], "generation": rec["generation"]}
                        registry.put(rec)
                    release.set()
                    lister.join(JOIN_S)
                self.assertTrue(free, "the listing copied its runs under the registry lock")
                self.assertEqual(registry.get("a")["state"], "stopped")
                # The listing answers with the runs as they were when it looked, whole.
                self.assertEqual([(run["run_id"], run["state"]) for run in answers[0]],
                                 [("a", "running"), ("b", "running")])

    def test_twelve_threads_start_update_list_page_and_stop_without_a_torn_answer(self) -> None:
        api, registry, _, _ = make_api()
        numbers = iter(range(10_000))
        naming = threading.Lock()

        def new_run_id() -> str:
            with naming:
                return f"run-{(next(numbers) * 7919) % 10_000:05d}"   # every id lands somewhere inside the order

        api._new_run_id = new_run_id
        ids, done, writers = [], threading.Event(), [6]
        rounds = 100

        def start_run(state_after: str) -> None:
            run_id = started(api)
            if state_after == "stopped":
                while (code := api.call("run.stop", {"run_id": run_id})["code"]) == "pending":
                    pass                            # the updaters won every compare of that Stop: ask again
                self.assertEqual(code, "stopped")
            ids.append((run_id, state_after))

        def writer(work):
            def body() -> None:
                try:
                    for _ in range(rounds):
                        work()
                finally:
                    with naming:
                        writers[0] -= 1
                        if not writers[0]:
                            done.set()
            return body

        def update() -> None:
            for run in registry.list_page(None, 3)[1]:
                if run["state"] == "running":
                    run["note"] = {"seen": [run["generation"]]}
                    try:
                        registry.put(run)
                    except StaleGeneration:
                        pass                        # another writer was first: the compare did its work

        def walk() -> list[dict]:
            after, walked = None, []
            while True:
                found, runs = registry.list_page(after, 7)
                self.assertTrue(found)
                walked.extend(runs[:7])
                if len(runs) <= 7:
                    return walked
                after = runs[6]["run_id"]

        def reader(read):
            def body() -> None:
                while not done.is_set():
                    known = {run_id for run_id, _ in list(ids)}
                    runs = read()
                    names = [run["run_id"] for run in runs]
                    self.assertEqual(names, sorted(set(names)))
                    self.assertLessEqual(known, set(names))     # a run stored before the listing is in it
                    for run in runs:
                        self.assertIn(run["state"], ("starting", "running", "stop_pending", "stopped"))
                        self.assertEqual(run["state"] == "stopped", run["stop_attestation"] is not None)
                        if "note" in run:
                            self.assertLess(run["note"]["seen"][0], run["generation"])
            return body

        run_all(self, [writer(lambda: start_run("running"))] * 2 + [writer(lambda: start_run("stopped"))] * 2
                + [writer(update)] * 2 + [reader(registry.list)] * 2 + [reader(walk)] * 4)
        self.assertEqual({run["run_id"]: run["state"] for run in registry.list()}, dict(ids))
        self.assertEqual(len(ids), 4 * rounds)
        self.assertEqual(registry.list(), replaced_list_page(registry, None, len(ids))[1])


class EqualToAll(type):
    """A metaclass whose classes say they equal any type."""

    def __eq__(cls, other) -> bool:
        return True

    def __ne__(cls, other) -> bool:
        return False

    __hash__ = type.__hash__


class Spoof(metaclass=EqualToAll):
    pass


SpoofList = EqualToAll("SpoofList", (list,), {})
SpoofFloat = EqualToAll("SpoofFloat", (float,), {})


class OperatorRowTypeTests(unittest.TestCase):
    @staticmethod
    def read(rows, **kwargs) -> dict:
        reads = OperatorReads({"positions": lambda: {"venue": "paper", "rows": rows}}, **kwargs)
        return reads.call("operator.positions.inspect", {})

    def test_a_value_whose_metaclass_answers_equal_is_not_a_scalar(self) -> None:
        self.assertTrue(type(Spoof()) in (str, int))            # what a membership check would have been told
        for value in (Spoof(), SpoofList(), SpoofFloat("nan"), SpoofFloat(1.0), [1], {}, (1,), b"x"):
            answer = self.read([{"symbol": "A"}, {"symbol": value}])
            self.assertEqual((answer["code"], answer["detail"], answer["result"]),
                             (operator_reads.ROW_INVALID, "row 1: value_type", {}))

    def test_a_row_or_rows_whose_metaclass_answers_equal_is_refused(self) -> None:
        self.assertEqual(self.read([Spoof()])["code"], operator_reads.ROW_INVALID)
        self.assertEqual(self.read(SpoofList([{"symbol": "A"}]))["code"], operator_reads.SOURCE_INVALID)

    def test_a_clock_whose_answer_only_claims_to_be_a_number_dates_nothing(self) -> None:
        self.assertIsNone(self.read([], clock=lambda: SpoofFloat(5.0))["served_at"])
        self.assertEqual([self.read([], clock=lambda at=at: at)["served_at"] for at in (5, 5.5, True, float("inf"))],
                         [5.0, 5.5, None, None])

    def test_every_json_scalar_is_still_served(self) -> None:
        row = {"a": "x", "b": 1, "c": 1.5, "d": True, "e": None, "f": False}
        for rows in ([row], (row,)):
            answer = self.read(rows)
            self.assertEqual((answer["code"], answer["result"]["positions"]), ("ok", [{**row, "venue": "paper"}]))
        self.assertEqual(self.read([{"a": float("nan")}])["detail"], "row 0: non_finite")


class MemoryStore(CredentialStore):
    """The store's checks with no file under them, so they also run where the store refuses to open (Windows)."""

    def __init__(self, limit: FailedAuthLimit) -> None:
        self._lock, self._limit, self._wall = threading.Lock(), limit, time.time
        self._grants, self._by_digest = {}, {}

    def _refresh(self) -> None:
        pass

    def grant(self) -> str:
        token = "rct1_" + "A" * 43
        self._grants["ctk-a"] = {"token_id": "ctk-a", "token_sha256": creds._digest(token), "kind": "device",
                                 "id": "phone-1", "scopes": ["read"], "issued_at": 0, "expires_at": None,
                                 "revoked_at": None}
        self._by_digest[creds._digest(token)] = "ctk-a"
        return token


class RacingLimit(FailedAuthLimit):
    """Holds each thread's first ``blocked`` answer until ``racers`` threads have one: all of them were told that
    the peer may still try."""

    def __init__(self, racers: int, **kwargs) -> None:
        super().__init__(**kwargs)
        self.barrier, self.seen = threading.Barrier(racers), threading.local()

    def blocked(self, peer) -> bool:
        answer = super().blocked(peer)
        if not getattr(self.seen, "asked", False):
            self.seen.asked = True
            self.barrier.wait(JOIN_S)
        return answer


class FailedTokenLimitTests(unittest.TestCase):
    BAD = ("rct1_" + "B" * 43, "malformed")

    def setUp(self) -> None:
        self.enterContext(mock.patch.object(creds, "log"))

    def race(self, stores, limit: RacingLimit, tokens) -> list[str]:
        """One ``verify`` per token at once, round robin over ``stores``; the refusals, or the verified ids."""
        for _ in range(limit._max - 1):
            limit.failed("p")                       # one attempt left
        out: list[str] = []

        def attempt(n: int, token: str) -> None:
            try:
                out.append(stores[n % len(stores)].verify(token, peer="p").id)
            except CredentialRefused as exc:
                out.append(exc.detail)

        run_all(self, [lambda n=n, token=token: attempt(n, token) for n, token in enumerate(tokens)])
        return out

    def test_threads_racing_for_the_last_attempt_get_one_answer_between_them(self) -> None:
        for bad in self.BAD:
            with self.subTest(token=bad):
                limit = RacingLimit(12, max_failures=3)
                out = self.race([MemoryStore(limit)], limit, [bad] * 12)
                reason = "token_malformed" if bad == "malformed" else "token_unknown"
                self.assertEqual(sorted(out), sorted([reason] + ["auth_rate_limited"] * 11))
                self.assertEqual(len(limit._failures["p"]), 3)      # the count never passes the limit

    def test_two_stores_that_share_a_limit_share_its_last_attempt(self) -> None:
        limit = RacingLimit(12, max_failures=1)
        out = self.race([MemoryStore(limit), MemoryStore(limit)], limit, [self.BAD[0]] * 12)
        self.assertEqual((out.count("token_unknown"), out.count("auth_rate_limited")), (1, 11))

    def test_valid_tokens_at_once_are_all_verified_and_none_is_counted(self) -> None:
        limit = RacingLimit(12, max_failures=2)
        store = MemoryStore(limit)
        self.assertEqual(self.race([store], limit, [store.grant()] * 12), ["phone-1"] * 12)
        self.assertEqual(len(limit._failures["p"]), 1)

    def test_a_refused_peer_does_not_wait_for_the_stores_lock(self) -> None:
        limit = FailedAuthLimit(max_failures=1)
        store = MemoryStore(limit)
        token = store.grant()
        limit.failed("p")

        def attempt() -> None:
            with self.assertRaises(CredentialRefused) as caught:
                store.verify(token, peer="p")
            self.assertEqual(caught.exception.detail, "auth_rate_limited")

        with store._lock:
            run_all(self, [attempt])
        self.assertEqual(store.verify(token, peer="q").id, "phone-1")

    @unittest.skipIf(WIN, "the credential store on a file needs POSIX")
    def test_the_store_on_a_file_gives_the_last_attempt_out_once(self) -> None:
        base = tempfile.mkdtemp(prefix="w4l-creds-")
        self.addCleanup(shutil.rmtree, base, True)
        limit = RacingLimit(12, max_failures=3)
        store = CredentialStore(os.path.join(base, "state", "credentials.json"), limit=limit)
        out = self.race([store], limit, [self.BAD[0]] * 12)
        self.assertEqual((out.count("token_unknown"), out.count("auth_rate_limited")), (1, 11))


class JunctionTests(unittest.TestCase):
    def test_a_path_module_that_knows_junctions_is_asked_and_one_that_does_not_is_enough(self) -> None:
        linked = os.path.abspath(os.path.join(os.sep, "x", "linked"))
        below = os.path.join(linked, "y")
        old = SimpleNamespace(sep=os.sep, path=SimpleNamespace(
            abspath=os.path.abspath, splitdrive=os.path.splitdrive, join=os.path.join,
            isdir=lambda path: True, islink=lambda path: False, lexists=lambda path: True))
        paths.refuse_linked_component(below, os_mod=old)
        self.assertTrue(paths.real_dir(linked, old))
        new = SimpleNamespace(sep=os.sep, path=SimpleNamespace(
            **vars(old.path), isjunction=lambda path: path == linked))
        with self.assertRaises(OSError) as caught:
            paths.refuse_linked_component(below, os_mod=new)
        self.assertEqual((caught.exception.errno, caught.exception.filename), (errno.ELOOP, linked))
        self.assertFalse(paths.real_dir(linked, new))
        self.assertTrue(paths.real_dir(below, new))

    def test_one_lstat_tells_a_junction_from_a_folder(self) -> None:
        tag = 0xA0000003
        folder = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700)
        with mock.patch.object(stat, "IO_REPARSE_TAG_MOUNT_POINT", tag, create=True):
            paths.refuse_unless_dir("p", folder)
            paths.refuse_unless_dir("p", SimpleNamespace(st_mode=folder.st_mode, st_reparse_tag=0))
            with self.assertRaises(OSError) as caught:
                paths.refuse_unless_dir("p", SimpleNamespace(st_mode=folder.st_mode, st_reparse_tag=tag))
        self.assertEqual(caught.exception.errno, errno.ELOOP)

    @unittest.skipUnless(NATIVE_WIN, "NTFS junctions only")
    def test_a_real_junction_is_refused_and_nothing_is_written_through_it(self) -> None:
        import _winapi

        root = os.path.realpath(tempfile.mkdtemp(prefix="w4l-junction-"))
        self.addCleanup(shutil.rmtree, root, True)
        home, target, linked_home = (os.path.join(root, name) for name in ("home", "target", "linked"))
        os.mkdir(home)
        os.mkdir(target)
        junction = os.path.join(home, "state")
        for source, link in ((target, junction), (home, linked_home)):
            _winapi.CreateJunction(source, link)
            self.addCleanup(os.rmdir, link)         # the junction only, before the tree goes
        self.assertFalse(paths.real_dir(junction))
        for check in (lambda: paths.refuse_unless_dir(junction, os.lstat(junction)),
                      lambda: paths.refuse_linked_component(os.path.join(junction, "a"), base=home),
                      lambda: observe._ensure_dir(junction, home=home, tighten=False, base=home),
                      lambda: observe._ensure_dir(junction, home=home, tighten=False, base=junction)):
            with self.assertRaises(OSError) as caught:
                check()
            self.assertEqual(caught.exception.errno, errno.ELOOP)
        out = io.StringIO()
        code = observe.command(out, home=home, project=home, state_home=junction, runner=lambda argv: 1)
        self.assertEqual((code, json.loads(out.getvalue())["code"]), (1, "filesystem_error"))
        self.assertEqual(os.listdir(target), [])
        # A home that is itself a junction is the base the walk starts from, as a linked home is.
        out = io.StringIO()
        code = observe.command(out, home=linked_home, project=linked_home,
                               state_home=os.path.join(linked_home, "fresh"), runner=lambda argv: 1)
        self.assertEqual(code, 0, out.getvalue())
        self.assertTrue(os.path.isfile(os.path.join(home, "fresh", "recursion", "observe", "record.json")))


@unittest.skipUnless(os.environ.get("RECURSION_RUN_BENCH") == "1", "set RECURSION_RUN_BENCH=1 to time list_page")
class ListPageBenchmark(unittest.TestCase):
    @staticmethod
    def median_us(call, repeats: int) -> float:
        times = []
        for _ in range(repeats):
            began = time.perf_counter_ns()
            call()
            times.append(time.perf_counter_ns() - began)
        return sorted(times)[repeats // 2] / 1000

    def test_list_page_against_the_replaced_pager(self) -> None:
        print(f"\npython {sys.version.split()[0]} gil={getattr(sys, '_is_gil_enabled', lambda: True)()}")
        for count in (10_000, 40_000):
            registry, _ = filled(count)
            after = f"run-{count // 2:06d}"
            registry.list_page(None, 1)
            for limit in (1, 100):
                old = self.median_us(lambda: replaced_list_page(registry, after, limit), 60)
                new = self.median_us(lambda: registry.list_page(after, limit), 600)
                print(f"runs={count} limit={limit}: {old:.1f} us -> {new:.1f} us ({old / new:.1f}x)")
                self.assertLess(new, old)
            for name, page in (("replaced", lambda: replaced_list_page(registry, after, 100)),
                               ("list_page", lambda: registry.list_page(after, 100))):
                print(f"runs={count} lock wait under 12 listers, {name}: {self.lock_wait_us(registry, page):.1f} us")

    def lock_wait_us(self, registry: InMemoryRunRegistry, page) -> float:
        """The median wait for ``_lock``, which a Stop's writes take, while 12 threads list."""
        done, waits = threading.Event(), []

        def lister() -> None:
            while not done.is_set():
                page()

        def stopper() -> None:
            try:
                for _ in range(200):
                    began = time.perf_counter_ns()
                    with registry._lock:
                        waits.append(time.perf_counter_ns() - began)
                    time.sleep(0.0005)
            finally:
                done.set()

        run_all(self, [stopper] + [lister] * 12)
        return sorted(waits)[len(waits) // 2] / 1000


if __name__ == "__main__":
    unittest.main()
