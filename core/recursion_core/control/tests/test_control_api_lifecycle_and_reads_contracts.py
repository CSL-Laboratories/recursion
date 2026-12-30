"""Contracts across ``control/``: dispatch, the run lifecycle, paging, operator reads, credentials and approvals.

Everything is in memory: a fake cleanup layer and starter, a ``:memory:`` event store, and a credential store whose
file is a list. So no test skips on a platform, and none opens a socket, starts a process or writes a file. Threads
meet at a barrier or an event, every wait is bounded, and clocks are fake.
"""

from __future__ import annotations

import contextlib
import copy
import json
import logging
import sqlite3
import threading
import time
import unittest
from types import SimpleNamespace

from recursion_core.approvals.hooks import install_tenant
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.control import operator_reads as reads
from recursion_core.control.api import LIST_LIMIT_MAX, ControlAPI
from recursion_core.control.credentials import (
    CredentialRefused, CredentialStore, CredentialStoreError, FailedAuthLimit)
from recursion_core.control.hooks import Principal
from recursion_core.control.methods import METHODS, MethodTable
from recursion_core.control.methods.approval import handlers
from recursion_core.control.registry import (
    EMPTY, POPULATED, TIMEOUT, UNKNOWN, InMemoryRunRegistry, JoinRefused, StaleGeneration, StopUnattested)
from recursion_core.control.scopes import Authorizer
from recursion_core.control.tests.fakes import FakeKillTree, FakeStarter, make_api, started

BOUND_S = 10.0
START = {"tenant": "t1", "engine": "codex", "prompt": "p"}
POSITIONS = "operator.positions.inspect"


def setUpModule() -> None:
    unittest.addModuleCleanup(logging.disable, logging.root.manager.disable)
    logging.disable(logging.CRITICAL)  # refusals are logged by design; the answers are what is asserted


class Text(str):
    """A ``str`` subclass: equal to its text, but never exactly a ``str``."""


class Lying(type):
    """A metaclass whose classes claim to equal every other type."""

    def __eq__(cls, other) -> bool:
        return True

    def __hash__(cls) -> int:
        return hash(dict)


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class Unreachable:
    """A registry whose every operation fails with a message that must never reach a caller."""

    def _fail(self, *args):
        raise OSError("secret-dsn")

    get = list = put = find_start = _fail


class ListOnly(InMemoryRunRegistry):
    """Replaces ``list``, so the API pages the whole list itself instead of calling ``list_page``."""

    def list(self):
        return super().list()


class MemoryStore:
    """The event store's transaction helper over ``:memory:``: one transaction at a time, all or nothing."""

    def __init__(self) -> None:
        self._db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self._lock = threading.Lock()
        self.receipts, self.events, self.close = {}, [], self._db.close

    def register_tables(self, lane, version, ddl) -> None:
        self._db.executescript(ddl)

    @contextlib.contextmanager
    def transaction(self):
        with self._lock:
            before = dict(self.receipts), list(self.events)
            self._db.execute("BEGIN")
            try:
                yield self
            except BaseException:
                self._db.execute("ROLLBACK")
                self.receipts, self.events = before
                raise
            self._db.execute("COMMIT")

    def execute(self, sql, params=()) -> list:
        return self._db.execute(sql, params).fetchall()

    def append(self, event) -> None:
        self.events.append(copy.deepcopy(event))

    def receipt_get(self, *key):
        return copy.deepcopy(self.receipts.get(key))

    def receipt_put(self, tenant, method, command_id, digest, answer) -> None:
        self.receipts[(tenant, method, command_id)] = (digest, copy.deepcopy(answer))


class MemoryCredentials(CredentialStore):
    """The real mint, revoke, verify and reload over a list in place of the POSIX-only file."""

    def __init__(self, *, wall, limit=None, emit=None) -> None:
        self._wall, self._emit, self._limit = wall, emit, limit or FailedAuthLimit(clock=wall)
        self._lock, self._grants, self._by_digest = threading.Lock(), {}, {}
        self._document, self.writes, self.fault = [], 0, None  # the fault: "lock", "read" or "write"
        self._seen = self._identity()

    def _step(self, name: str) -> None:
        if self.fault == name:
            raise CredentialStoreError(name)

    def _file_lock(self):
        self._step("lock")
        return contextlib.nullcontext()

    def _identity(self):
        self._step("read")
        return (self.writes,)

    def _load(self):
        return copy.deepcopy(self._document), self._identity()

    def _write(self, grants) -> None:
        self._step("write")
        self._document, self.writes = copy.deepcopy(list(grants)), self.writes + 1


def together(test: unittest.TestCase, works: list) -> list:
    """Run every function on its own thread from one barrier; their results in order. A failure fails the test."""
    barrier, results, errors = threading.Barrier(len(works)), [None] * len(works), []

    def run(index: int, work) -> None:
        try:
            barrier.wait(BOUND_S)
            results[index] = work()
        except Exception as exc:  # noqa: BLE001 - reported by the assertion below
            errors.append(repr(exc))

    threads = [threading.Thread(target=run, args=item, daemon=True) for item in enumerate(works)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(BOUND_S)
    test.assertEqual((errors, [t.name for t in threads if t.is_alive()]), ([], []))
    return results


class DispatchContracts(unittest.TestCase):
    def test_only_an_exact_method_name_dispatches(self) -> None:
        api, _, kill, starter = make_api(registry=Unreachable())
        for method in ("", "run", "stop", "run.stop ", " run.list", "RUN.STATUS", "run.Start", "run.restart", "_reg"):
            with self.subTest(method=method):
                self.assertEqual(api.call(method, {"run_id": "run-1"}), {"code": "method_unknown", "detail": method})
        self.assertEqual((kill.requests, kill.confirms, starter.calls), ([], [], []))

    def test_a_malformed_payload_names_its_field_and_reaches_nothing(self) -> None:
        cases = [
            ("run.stop", [("run_id", "run-1")], "arguments_invalid"), ("run.stop", {1: "run-1"}, "arguments_invalid"),
            ("run.stop", None, "run_id"), ("run.stop", {"run_id": ""}, "run_id"),
            ("run.status", {"run_id": Text("run-1")}, "run_id"), ("run.status", {"run_id": "\ud800"}, "run_id"),
            ("run.status", {"run_id": "run-1", "force": True}, "arguments_invalid"),
            ("run.start", {**START, "prompt": "\udfff"}, "prompt"), ("run.start", {**START, "tenant": 7}, "tenant"),
            ("run.start", {"prompt": ""}, "tenant"), ("run.start", {**START, "client_key": 7}, "client_key"),
            ("run.start", {**START, "run_id": "mine"}, "arguments_invalid"),  # the API picks the run id, not a caller
            ("run.list", {"after": ""}, "after"),
            *(("run.list", {"limit": bad}, "limit") for bad in (0, -1, LIST_LIMIT_MAX + 1, True, 1.0, "1")),
        ]
        api, _, kill, starter = make_api(registry=Unreachable())
        for method, params, detail in cases:
            with self.subTest(method=method, params=params):
                self.assertEqual(api.call(method, params), {"code": "request_invalid", "detail": detail})
        self.assertEqual((kill.requests, starter.calls), ([], []))

    def test_a_registry_fault_is_typed_by_operation_without_its_message(self) -> None:
        api, _, kill, starter = make_api(registry=Unreachable())
        for method, params, op in (("run.status", {"run_id": "r"}, "get"), ("run.stop", {"run_id": "r"}, "get"),
                                   ("run.list", {}, "list"), ("run.list", {"limit": 1}, "list"),
                                   ("run.start", START, "put"),
                                   ("run.start", {**START, "client_key": ""}, "find_start")):
            with self.subTest(method=method, params=params):
                self.assertEqual(api.call(method, params), {"code": "registry_unavailable", "detail": f"{op}:OSError"})
        self.assertEqual((kill.requests, starter.calls), ([], []))


class LifecycleContracts(unittest.TestCase):
    def test_a_run_is_recorded_starting_before_it_launches(self) -> None:
        def starter(params: dict) -> dict:
            seen.append(api.call("run.status", {"run_id": params["run_id"]})["run"])
            return {"cgroup": "/cg/one"}

        seen: list = []
        api, registry, _, _ = make_api(starter=starter)
        run_id = started(api)
        seen.append(registry.get(run_id))
        self.assertEqual(api.call("run.stop", {"run_id": run_id})["code"], "stopped")
        seen.append(registry.get(run_id))
        self.assertEqual([(rec["state"], rec["cgroup"], rec["generation"]) for rec in seen],
                         [("starting", None, 1), ("running", "/cg/one", 2), ("stopped", "/cg/one", 3)])

    def test_only_a_confirmed_empty_cgroup_is_stopped(self) -> None:
        for answer, reason in ((POPULATED, "cgroup_populated"), (TIMEOUT, "confirm_timeout"),
                               (UNKNOWN, "confirm_unknown"), (None, "confirm_unknown"), (True, "confirm_unknown"),
                               ("EMPTY", "confirm_unknown"), ("stopped", "confirm_unknown"),
                               (OSError("secret"), "cleanup_error:OSError")):
            with self.subTest(answer=answer):
                api, registry, kill, _ = make_api(FakeKillTree((answer, EMPTY)))
                run_id = started(api)
                self.assertEqual(api.call("run.stop", {"run_id": run_id}),
                                 {"code": "pending", "run_id": run_id, "state": "pending", "reason": reason})
                self.assertEqual(registry.get(run_id)["state"], "stop_pending")
                self.assertEqual(api.call("run.stop", {"run_id": run_id})["code"], "stopped")
                self.assertEqual((len(kill.requests), len(kill.confirms)), (1, 2))  # a re-check sends nothing new

    def test_no_transition_leaves_stopped(self) -> None:
        api, registry, _, _ = make_api()
        run_id = started(api)
        api.call("run.stop", {"run_id": run_id})
        kept = registry.get(run_id)
        for state in ("starting", "running", "stop_pending", "start_failed", None):
            with self.assertRaises(StaleGeneration, msg=state):
                registry.put(dict(kept, state=state))
        with self.assertRaises(StopUnattested):
            registry.put(dict(kept, cgroup="/cg/other"))
        with self.assertRaises(JoinRefused) as refused:
            registry.join_member(run_id, kept["generation"], "late", 7)
        self.assertEqual((refused.exception.detail, registry.get(run_id)), ("stopped", kept))


class PagingContracts(unittest.TestCase):
    def test_every_limit_walks_every_run_once_and_the_last_page_has_no_cursor(self) -> None:
        names = ["run-2", "run-10", "run-1", "run-b", "run-a", "run-B"]
        for registry in (InMemoryRunRegistry, ListOnly):
            api = make_api(registry=registry([{**START, "run_id": n, "state": "running"} for n in names]))[0]
            for limit in range(1, len(names) + 2):
                with self.subTest(registry=registry.__name__, limit=limit):
                    pages, page = [], {"next_after": None}
                    while "next_after" in page and len(pages) <= len(names):
                        page = api.call("run.list", {"limit": limit, "after": page["next_after"]})
                        pages.append([rec["run_id"] for rec in page["runs"]])
                        self.assertIn(page.get("next_after"), (None, *pages[-1][-1:]))
                    whole = sorted(names)
                    self.assertEqual(pages, [whole[i:i + limit] for i in range(0, len(whole), limit)])

    def test_a_cursor_outlives_a_stop_and_an_insert(self) -> None:
        for registry in (InMemoryRunRegistry(), ListOnly()):
            with self.subTest(registry=type(registry).__name__):
                api = make_api(registry=registry)[0]
                for _ in range(3):
                    started(api)
                cursor = api.call("run.list", {"limit": 2})["next_after"]
                api.call("run.stop", {"run_id": cursor})
                for name in ("run-0", "run-25"):  # one before the cursor, one just after it
                    registry.put({**START, "run_id": name, "state": "running"})
                rest = api.call("run.list", {"limit": 5, "after": cursor})
                self.assertEqual([rec["run_id"] for rec in rest["runs"]], ["run-25", "run-3"])
                self.assertEqual(api.call("run.list", {"limit": 5, "after": "run-3"}), {"code": "ok", "runs": []})
                self.assertEqual(api.call("run.list", {"limit": 5, "after": "run-9"}),
                                 {"code": "request_invalid", "detail": "after_unknown"})


class OperatorReadContracts(unittest.TestCase):
    def test_a_type_that_only_looks_right_withholds_the_whole_read(self) -> None:
        Row, Name, Count = Lying("Row", (dict,), {}), Lying("Name", (str,), {}), type("Count", (int,), {})
        good = {"symbol": "TEST", "quantity": 5}
        cases = [({"rows": [good, bad]}, "row_invalid", detail) for bad, detail in (
            (Row(good), "row 1: not_a_dict"), ({Name("symbol"): "TEST"}, "row 1: key"),
            ({"quantity": Count(5)}, "row 1: value_type"), ({"symbol": Text("TEST")}, "row 1: value_type"),
            ({"nested": {}}, "row 1: value_type"), ({"quantity": float("nan")}, "row 1: non_finite"))]
        cases += [({"venue": Name("paper")}, "venue_refused", "source venue"), ({"rows": {}}, "source_invalid", "rows"),
                  ({"stale": Row()}, "source_invalid", "stale"), ({"stale": 1}, "source_invalid", "stale"),
                  ({"rows": [], "empty_reason": Name("none")}, "source_invalid", "empty_reason")]
        for change, code, detail in cases:
            with self.subTest(detail=detail):
                surface = reads.OperatorReads({"positions": lambda c=change: {"venue": "paper", "rows": [good], **c}})
                answer = surface.call(POSITIONS)
                self.assertEqual((answer["code"], answer.get("detail"), answer["result"]), (code, detail, {}))
        for name, params, code in ((Name(POSITIONS), {}, "method_not_allowed"), (POSITIONS, Row(), "request_invalid")):
            self.assertEqual(reads.OperatorReads().call(name, params)["code"], code)

    def test_every_envelope_has_no_authority_and_owns_its_profile(self) -> None:
        profile = {"profile_id": "p1", "limits": {"max": 1}}
        for clock, served in ((lambda: 5, 5.0), (lambda: True, None), (lambda: 1e999, None), (lambda: 1 / 0, None)):
            surface = reads.OperatorReads(profile=profile, clock=clock)
            answers = [surface.call(name) for name in (*reads.METHODS, "run.stop")]
            self.assertEqual({answer["served_at"] for answer in answers}, {served})
        answers += [reads.refusal(code, command="c" * 129) for code in reads.CODES - {"ok", "control_api_unavailable"}]
        for answer in answers:
            with self.subTest(code=answer["code"], command=answer["command"]):
                self.assertEqual((answer["authority_effect"], answer["order_path"]), ("none", "none"))
                self.assertEqual([error["code"] for error in answer["errors"]],
                                 [] if answer["code"] == "ok" else [answer["status_code"]])
                self.assertEqual(json.loads(json.dumps(answer, allow_nan=False)), answer)
        self.assertEqual({answer["command"] for answer in answers[4:]}, {None})  # an over-long name is not echoed
        for held in (profile, answers[0]["profile"], surface.profile):
            held["limits"]["max"] = 99
        self.assertEqual(surface.call(POSITIONS)["profile"], {"profile_id": "p1", "limits": {"max": 1}})


class CredentialContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.clock, self.told = Clock(), []
        self.limit = FailedAuthLimit(max_failures=3, window_s=60.0, max_peers=2, clock=self.clock)
        self.store = MemoryCredentials(wall=self.clock, limit=self.limit, emit=lambda *notice: self.told.append(notice))

    def refused(self, token, peer="peer") -> str:
        with self.assertRaises(CredentialRefused) as caught:
            self.store.verify(token, peer=peer)
        return caught.exception.detail

    def test_the_lockout_opens_at_the_limit_and_slides_out_of_the_window(self) -> None:
        seen = []
        for now in (1000.0, 1010.0, 1020.0):
            self.clock.now = now
            seen.append((self.limit.blocked("peer"), self.limit.failed("peer")))
        self.assertEqual(seen, [(False, False), (False, False), (False, True)])
        for now, blocked in ((1059.999, True), (1060.0, False)):  # the oldest failure leaves at exactly 60 s
            self.clock.now = now
            self.assertEqual(self.limit.blocked("peer"), blocked)
        self.assertTrue(self.limit.failed("peer"))  # two are still in the window: one more locks again

    def test_a_flood_of_peers_forgets_the_one_that_failed_least_recently(self) -> None:
        for peer in ("old", "busy", "old", "old", "new"):  # "old" failed after "busy", so "busy" goes
            self.limit.failed(peer)
        self.assertTrue(self.limit.blocked("old"))
        self.assertEqual([self.limit.failed("busy") for _ in range(3)], [False, False, True])

    def test_a_locked_peer_is_refused_a_valid_token_and_a_store_fault_is_not_its_failure(self) -> None:
        token, minted = self.store.mint("device", "phone", ["read"])
        self.store.fault = "read"
        self.assertEqual({self.refused(token) for _ in range(5)}, {"store_unavailable"})
        self.store.fault = None
        self.assertEqual([self.refused("bad"), self.refused("rct1_" + "x" * 43)], ["token_malformed", "token_unknown"])
        self.assertEqual(self.store.verify(token, peer="peer"), minted)  # a good check does not clear the count
        self.assertEqual([self.refused("bad"), self.refused(token)], ["token_malformed", "auth_rate_limited"])
        self.assertEqual(self.store.verify(token, peer="other"), minted)
        self.clock.now += 59.0
        self.assertEqual({self.refused(token) for _ in range(3)}, {"auth_rate_limited"})
        self.clock.now += 1.0  # being refused while locked did not extend the lock
        self.assertFalse(self.limit.blocked("peer"))

    def test_a_revocation_refuses_at_once_and_is_announced_only_when_written(self) -> None:
        token, minted = self.store.mint("agent", "a1", ["read", "run"])
        self.told.clear()
        for self.store.fault in ("lock", "write"):
            with self.assertRaises(CredentialStoreError):
                self.store.revoke(minted.token_id)
            self.assertEqual((self.refused(token), self.told), ("token_revoked", []))
        self.assertEqual(self.store.grant_scopes(minted.token_id, "agent", "a1"), frozenset())
        self.store.fault, self.clock.now = None, 2000.0
        for _ in range(2):
            self.assertEqual(self.store.revoke(minted.token_id).revoked_at, 1000)  # the first time stays
        self.assertEqual(self.told, [("credential.revoked", {"token_id": minted.token_id, "kind": "agent", "id": "a1",
                                                             "revoked_at": 1000})])

    def test_the_authorizer_follows_the_live_grant_within_its_ceiling(self) -> None:
        for kind, scope in (("device", "manage"), ("plugin", "approve"), ("session", "approve"), ("agent", "approve")):
            with self.assertRaises(CredentialRefused, msg=kind) as caught:
                self.store.mint(kind, "x", ["read", scope])
            self.assertEqual(caught.exception.detail, f"{scope}_never_granted")
        runs = {"mine": {"launch": {"session_id": "s1"}}, "theirs": {"launch": {"session_id": "s2"}}}
        authorize = Authorizer(scope_of=lambda m: METHODS[m].scope, credentials=self.store, run_record=runs.get)
        _, reader = self.store.mint("session", "s1", ["read"])
        _, runner = self.store.mint("session", "s1", ["read", "run"])

        def verdict(grant, method, run_id="mine", **over):
            who = SimpleNamespace(**{"kind": "session", "id": "s1", "in_run_unit": False, "grant": grant, **over})
            answer = authorize(who, method, {"run_id": run_id})
            return answer and answer[1]

        self.assertEqual([verdict(reader.token_id, m) for m in ("run.status", "run.stop", "approval.answer")],
                         [None, "needs_run", "needs_approve"])
        self.assertEqual([verdict(runner.token_id, "run.stop", r) for r in ("mine", "theirs", "gone")],
                         [None, "run_outside_session", "run_not_owned"])
        self.assertEqual(verdict(runner.token_id, "run.stop", in_run_unit=None), "peer is inside a run unit")
        self.assertEqual(verdict(runner.token_id, "run.stop", kind="owner"), "needs_run")
        self.store.revoke(runner.token_id)
        self.assertEqual(verdict(runner.token_id, "run.stop"), "needs_run")


class ApprovalContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.clock, self.store, self.count = Clock(1_789_000_000.0), MemoryStore(), 0
        self.addCleanup(self.store.close)
        self.queue, self.table = ApprovalQueue(clock=self.clock), MethodTable()
        self.queue.attach(self.store)
        self.table.store = self.store
        for name, handler in handlers(self.queue).items():
            self.table.register(name, handler, tenant=None if name == "approval.list" else install_tenant)

    def request(self, amount: int = 1) -> str:
        effect = {"schema": "csl-effect/vNext", "kind": "order.place", "plugin_id": "desk", "run_id": "run-1",
                  "connection": "api_key:paper-1", "currency": "USD", "amount_minor": amount, "payload": {},
                  "scope": {"account": "main", "venue": "sim", "contract_family": "spot", "adapter": "sim-v1",
                            "environment": "paper"}}
        return self.queue.request("plugin_effect", effect, run_id="run-1")

    def record(self, approval_id: str) -> dict:
        (row,) = self.store.execute("SELECT record FROM approvals_records WHERE approval_id = ?", (approval_id,))
        return json.loads(row[0])

    def call(self, verb: str, approval_id: str, answer=None, principal=Principal("owner", "local"), **over) -> dict:
        self.count += 1
        params = {"command_id": f"cmd-{self.count:08d}", "approval_id": approval_id, "surface": "cli"}
        if verb == "answer":
            params.update(expected_revision=1, digest=self.record(approval_id)["digest"], answer=answer)
        return self.table.dispatch(f"approval.{verb}", {**params, **over}, principal, None)

    def settle(self, approval_id: str, answer: str) -> dict:
        self.call("open", approval_id)
        return self.call("answer", approval_id, answer)

    def test_only_an_owner_or_device_outside_a_run_unit_answers(self) -> None:
        approval_id = self.request()
        public = {"public": lambda: {"kind": "owner", "id": "local"}}
        for who in (None, Principal("plugin", "desk"), Principal("session", "s1"), Principal("internal", "core"),
                    Principal("owner", "local", in_run_unit=True), SimpleNamespace(**public),
                    SimpleNamespace(in_run_unit=None, **public), SimpleNamespace(in_run_unit=0, **public)):
            for verb in ("open", "answer"):
                with self.subTest(who=who, verb=verb):
                    self.assertEqual(self.call(verb, approval_id, "approve", who),
                                     {"code": "scope_refused", "detail": "approve"})
        self.assertEqual((self.store.receipts, self.record(approval_id)["opened_by"]), ({}, []))
        self.assertEqual(self.call("open", approval_id, principal=Principal("device", "phone"))["code"], "ok")

    def test_an_answer_needs_the_shown_request_and_the_first_one_wins(self) -> None:
        approval_id, told = self.request(), []
        self.queue.subscribe_answered(lambda record, binding: told.append(record["state"]))
        self.assertEqual(self.call("answer", approval_id, "approve")["code"], "prompt_not_shown")
        self.call("open", approval_id)
        phone = Principal("device", "phone")
        for over, refusal in (({"principal": phone}, "prompt_not_shown"), ({"surface": "tui"}, "prompt_not_shown"),
                              ({"expected_revision": 2}, "stale_revision"), ({"digest": "0" * 64}, "digest_mismatch"),
                              ({"answer": "yes"}, "answer"), ({"expected_revision": True}, "expected_revision")):
            got = self.call("answer", approval_id, **{"answer": "approve", **over})
            self.assertEqual((got.get("detail", got["code"]), self.record(approval_id)["state"]), (refusal, "pending"))
        self.assertEqual(self.call("answer", approval_id, "approve")["approval"]["state"], "approved")
        self.assertEqual(self.call("answer", approval_id, "deny").get("detail"), "already_resolved")
        late = self.request(2)
        self.call("open", late)
        self.clock.now += 300.0  # exactly the plugin deadline: too late
        self.assertEqual(self.call("answer", late, "approve").get("detail"), "already_resolved")
        self.assertEqual((self.record(late)["state"], told), ("expired", ["approved", "expired"]))

    def test_a_veto_is_final_for_that_effect_even_after_an_approval(self) -> None:
        approved, refused, again, other = self.request(), self.request(), self.request(), self.request(2)
        self.assertEqual(self.settle(approved, "approve")["code"], "ok")
        self.assertEqual(self.settle(refused, "deny")["approval"]["state"], "denied")
        self.assertEqual(self.settle(again, "approve"),
                         {"code": "conflict", "detail": "approval_vetoed", "approval_id": again})
        self.assertEqual(self.record(again)["state"], "pending")
        with self.assertRaises(ApprovalRefused) as caught:
            self.queue.consume(approved, 1, self.record(approved)["digest"], None)
        self.assertEqual((caught.exception.code, self.record(approved)["state"]), ("approval_vetoed", "approved"))
        self.assertEqual(self.settle(other, "approve")["code"], "ok")  # another effect is not vetoed
        self.assertEqual(self.queue.consume(other, 1, self.record(other)["digest"], None)["state"], "consumed")


class ConcurrencyContracts(unittest.TestCase):
    def test_one_client_key_launches_once_from_many_threads(self) -> None:
        starter = FakeStarter()

        def slow(params: dict) -> dict:
            time.sleep(0.05)
            return starter(params)

        registry = InMemoryRunRegistry()
        api = ControlAPI(registry, FakeKillTree(), slow, clock=Clock())
        answers = together(self, [lambda: api.call("run.start", {**START, "client_key": "k"})] * 8)
        self.assertEqual(len(starter.calls), 1)
        self.assertEqual([answer["code"] for answer in answers], ["started"] * 8)
        self.assertEqual(sorted(answer["duplicate"] for answer in answers), [False] + [True] * 7)
        self.assertEqual({answer["run"]["run_id"] for answer in answers}, {registry.list()[0]["run_id"]})
        self.assertEqual((registry.locks.held_keys(), api._start_locks), ([], {}))

    def test_failed_checks_from_many_threads_are_each_counted_under_the_lock(self) -> None:
        inside, overlaps = threading.Lock(), []

        def clock() -> float:  # read inside the limit's lock, so two readers at once mean the lock is not held
            if not inside.acquire(blocking=False):
                overlaps.append(threading.get_ident())
                return 0.0
            try:
                time.sleep(0.001)
                return 0.0
            finally:
                inside.release()

        limit = FailedAuthLimit(max_failures=10, clock=clock)
        answers = together(self, [lambda: [limit.failed("peer") for _ in range(5)]] * 8)
        self.assertEqual(overlaps, [])
        self.assertEqual(sum(map(sum, answers)), 8 * 5 - 9)  # every check from the tenth on says refused
        self.assertTrue(limit.blocked("peer"))

    def test_pages_read_during_writes_are_ordered_whole_and_miss_no_earlier_run(self) -> None:
        registry = InMemoryRunRegistry()
        api = ControlAPI(registry, FakeKillTree(), FakeStarter(), clock=Clock())
        early = {started(api) for _ in range(12)}

        def write() -> list:
            return [api.call("run.stop", {"run_id": started(api)})["code"] for _ in range(12)]

        def walk() -> list:
            seen, page = [], {"next_after": None}
            while "next_after" in page and len(seen) <= 100:
                page = api.call("run.list", {"limit": 5, "after": page["next_after"]})
                seen += page["runs"]
            return seen

        results = together(self, [write] * 4 + [lambda: [walk() for _ in range(6)]] * 4)
        self.assertEqual(results[:4], [["stopped"] * 12] * 4)
        for seen in (seen for walks in results[4:] for seen in walks):
            ids = [rec["run_id"] for rec in seen]
            self.assertEqual(ids, sorted(set(ids)))
            self.assertLessEqual(early, set(ids))
            for rec in seen:  # a record is one whole snapshot: its state, generation and proof agree
                proof = rec["stop_attestation"]
                self.assertEqual((rec["state"], proof and proof["generation"] + 1),
                                 {1: ("starting", None), 2: ("running", None), 3: ("stopped", 3)}[rec["generation"]])
        self.assertEqual(len(registry.list()), 60)
