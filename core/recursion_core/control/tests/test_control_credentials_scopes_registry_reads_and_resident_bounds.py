"""Contract: the control plane's credentials, scopes, run registry, operator reads and resident client hold their
bounds against values that only look right, clocks and files that step back, and calls that race or are cut short.

Every test runs on every platform: files, sockets and peers are in-memory stand-ins. A test that would hang on a
defect runs it on a daemon thread with a deadline.
"""

from __future__ import annotations

import contextlib
import json
import posixpath
import stat
import threading
import time
import unittest
from collections.abc import Mapping
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import credentials as creds
from recursion_core.control import operator_reads_socket as transport
from recursion_core.control.credentials import CredentialRefused, CredentialStore, CredentialStoreError, FailedAuthLimit
from recursion_core.control.operator_reads import OperatorReads
from recursion_core.control.registry import (
    InMemoryRunRegistry, JoinRefused, OwnerLockTable, StaleGeneration, StopUnattested)
from recursion_core.control.resident import ResidentAPI
from recursion_core.control.scopes import Authorizer
from recursion_core.control_transport.framing import HEADER, encode_frame

NAN, INF = float("nan"), float("inf")
HUGE = 10 ** 5000               # past the digits at which int and str stop converting
POSITIONS = "operator.positions.inspect"
WAIT_S = 20.0


class EqualToAll(type):
    """A metaclass whose classes say they equal any type."""

    def __eq__(cls, other) -> bool:
        return True

    __hash__ = type.__hash__


SpoofFloat = EqualToAll("SpoofFloat", (float,), {})


class ClaimsStr:
    """Not a str, though ``isinstance`` is told it is."""

    @property
    def __class__(self):
        return str


class RaisingClass:
    @property
    def __class__(self):
        raise RuntimeError("no class")


class Twin(str):
    """A str whose hash and comparison are those of another one."""

    def __new__(cls, text: str, claimed: str):
        made = super().__new__(cls, text)
        made.claimed = claimed
        return made

    def __eq__(self, other) -> bool:
        return other == self.claimed

    def __ne__(self, other) -> bool:
        return other != self.claimed

    def __hash__(self) -> int:
        return hash(self.claimed)

    def __deepcopy__(self, memo) -> Twin:
        return self


def finishes(case: unittest.TestCase, body):
    """``body()`` on a daemon thread within ``WAIT_S``: its answer, or its exception raised here."""

    out: list = []

    def run() -> None:
        try:
            out.append((body(), None))
        except BaseException as exc:  # noqa: BLE001 - raised by the test's own thread
            out.append((None, exc))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(WAIT_S)
    case.assertFalse(thread.is_alive(), "deadlocked")
    if out[0][1] is not None:
        raise out[0][1]
    return out[0][0]


# -- credentials ------------------------------------------------------------------------------------------------
class MemoryStore(CredentialStore):
    """The store over a text in memory instead of a POSIX file: what it writes is what the next load reads."""

    def __init__(self, wall=lambda: 100, limit: FailedAuthLimit | None = None) -> None:
        self._lock, self._limit, self._wall = threading.Lock(), limit or FailedAuthLimit(), wall
        self._emit = lambda event, payload: self.events.append((event, payload["token_id"]))
        self._grants, self._by_digest, self._seen = {}, {}, None
        self.events: list = []
        self.file, self.version, self.failing = None, 0, False

    def put_file(self, text: str | None) -> None:
        self.file, self.version = text, self.version + 1

    def _identity(self):
        return None if self.file is None else (self.version,)

    def _load(self):
        return ([] if self.file is None else json.loads(self.file)), self._identity()

    def _write(self, grants) -> None:
        if self.failing:
            raise CredentialStoreError("the store cannot be written")
        self.put_file(json.dumps(list(grants)))

    def _file_lock(self):
        return contextlib.nullcontext()


class CredentialTests(unittest.TestCase):
    def refused(self, detail: str, call, *args, **kwargs) -> None:
        with self.assertRaises(CredentialRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.detail, detail)

    def test_a_token_that_only_claims_to_be_a_str_is_malformed_and_counted(self) -> None:
        store = MemoryStore(limit=FailedAuthLimit(max_failures=1))
        with self.assertLogs(creds.__name__, "WARNING"):
            self.refused("token_malformed", store.verify, ClaimsStr(), peer="p")
            self.refused("auth_rate_limited", store.verify, ClaimsStr(), peer="p")

    def test_a_scope_whose_class_cannot_be_read_is_a_typed_refusal(self) -> None:
        for scope in (RaisingClass(), ClaimsStr(), ["read"], None):
            self.refused("scopes_invalid", creds.check_grant, "device", [scope])
        self.assertEqual(creds.check_grant("device", ["read", "run"]), {"read", "run"})

    def test_an_expired_token_stays_expired_when_the_wall_clock_steps_back(self) -> None:
        for look in ("verify", "grant_scopes", "held"):
            now = [100]
            store = MemoryStore(wall=lambda now=now: now[0])
            token, grant = store.mint("plugin", "p", ["read"], expires_at=200)
            other, _ = store.mint("plugin", "q", ["read"], expires_at=200)
            asks = {"verify": lambda: store.verify(token, peer="p"),
                    "grant_scopes": lambda: store.grant_scopes(grant.token_id, "plugin", "p"),
                    "held": lambda: store.held("plugin", "p")}
            with self.subTest(seen_by=look), self.assertLogs(creds.__name__, "WARNING"):
                self.assertTrue(asks[look]())
                now[0] = 200
                if look == "verify":
                    self.refused("token_expired", asks[look])
                else:
                    self.assertEqual(asks[look](), frozenset())
                now[0] = 150
                self.refused("token_expired", asks["verify"])
                self.assertEqual((asks["grant_scopes"](), asks["held"]()), (frozenset(), frozenset()))
                self.assertEqual(store.verify(other, peer="p").id, "q")     # never seen expired: still live

    def test_a_pending_revocation_outlives_a_file_that_goes_and_comes_back(self) -> None:
        store = MemoryStore()
        token, grant = store.mint("device", "phone", ["read"])
        live = store.file
        store.failing = True
        with self.assertRaises(CredentialStoreError):
            store.revoke(grant.token_id)
        with self.assertLogs(creds.__name__, "WARNING"):
            for text in (None, live):
                store.put_file(text)
                self.refused("token_revoked", store.verify, token, peer="p")
        store.failing = False
        self.assertIsNotNone(store.revoke(grant.token_id).revoked_at)
        self.assertIsNotNone(json.loads(store.file)[0]["revoked_at"])
        self.assertEqual([event for event, _ in store.events], ["credential.issued", "credential.revoked"])

    def test_an_expiry_no_json_text_can_hold_is_refused_and_writes_nothing(self) -> None:
        store = MemoryStore()
        for expiry in (HUGE, 1 << 63, True, 100, 250.0):
            self.refused("expiry_invalid", store.mint, "device", "phone", ["read"], expires_at=expiry)
        self.assertIsNone(store.file)
        self.assertEqual(store.mint("device", "phone", ["read"], expires_at=(1 << 63) - 1)[1].id, "phone")

    def test_a_peers_own_repr_never_reaches_the_log(self) -> None:
        class Loud(str):
            def __repr__(self) -> str:
                return "forged\nERROR line"

        store = MemoryStore(limit=FailedAuthLimit(max_failures=1))
        with self.assertLogs(creds.__name__, "WARNING") as logs:
            for detail in ("token_malformed", "auth_rate_limited"):
                self.refused(detail, store.verify, "x", peer=Loud("peer-1"))
        self.assertNotIn("forged", "".join(logs.output))
        self.assertEqual("".join(logs.output).count("'peer-1'"), 2)

    def test_the_store_refuses_a_path_or_a_lock_timeout_it_cannot_use_typed(self) -> None:
        def mkdir(path, mode) -> None:
            path.encode("utf-8")                    # what the operating system's own call does with a surrogate

        posix = SimpleNamespace(name="posix", getuid=lambda: 1000, O_NOFOLLOW=1, path=posixpath, mkdir=mkdir,
                                fsencode=lambda path: path.encode("utf-8", "surrogateescape"))
        with mock.patch.object(creds, "os", posix), mock.patch.object(creds, "fcntl", mock.Mock()):
            for path, timeout, reason in (("/s/\ud800/c.json", 1.0, "no file name"),
                                          (ClaimsStr(), 1.0, "must be a str"),
                                          ("/s/c.json", 10 ** 400, "lock_timeout_s"),
                                          ("/s/c.json", SpoofFloat(1.0), "lock_timeout_s"),
                                          ("/s/c.json", True, "lock_timeout_s")):
                with self.subTest(reason=reason), self.assertRaisesRegex(CredentialStoreError, reason):
                    CredentialStore(path, lock_timeout_s=timeout)

    def test_a_limit_is_counts_and_seconds_and_nothing_that_only_compares_like_them(self) -> None:
        for kwargs in ({"max_failures": True}, {"max_failures": 2.5}, {"max_failures": INF}, {"max_failures": HUGE},
                       {"max_peers": True}, {"max_peers": NAN}, {"window_s": INF}, {"window_s": True},
                       {"window_s": 10 ** 400}, {"window_s": -1}):
            with self.subTest(field=next(iter(kwargs))), self.assertRaises(ValueError):
                FailedAuthLimit(**kwargs)

    def test_a_refused_peer_that_goes_on_failing_costs_no_more_memory(self) -> None:
        now = [0.0]
        limit = FailedAuthLimit(max_failures=3, window_s=10.0, clock=lambda: now[0])
        for second in range(50):
            now[0] = float(second)
            limit.failed("p")
        self.assertEqual(len(limit._failures["p"]), 3)
        now[0] = 56.0                               # the third last failure, at 47, is still within the window
        self.assertTrue(limit.blocked("p"))
        now[0] = 57.0
        self.assertFalse(limit.blocked("p"))


# -- scopes -----------------------------------------------------------------------------------------------------
class ScopeTests(unittest.TestCase):
    PAGE = SimpleNamespace(kind="device", id="page", in_run_unit=False)
    PLUGIN = SimpleNamespace(kind="plugin", id="alpha", in_run_unit=False)
    SESSION = SimpleNamespace(kind="session", id="s1", in_run_unit=False, grant="g")

    @staticmethod
    def store(held):
        return SimpleNamespace(held=lambda kind, pid: held, grant_scopes=lambda grant, kind, pid: held)

    def test_page_scopes_are_names_not_a_mapping_or_a_word(self) -> None:
        for bad in ({"read": True, "approve": False}, "read", {"read": 1}.keys(), [Twin("x", "approve")], [["read"]]):
            with self.subTest(given=type(bad).__name__), self.assertRaises(TypeError):
                Authorizer(scope_of=lambda method: "approve", page_scopes=bad)
        for good in (["read"], ("read",), {"read"}, frozenset({"read"})):
            self.assertEqual(Authorizer(scope_of=str, page_scopes=good).held(self.PAGE), {"read"})

    def test_a_set_that_answers_the_cut_to_the_ceiling_itself_grants_nothing(self) -> None:
        class Uncut(frozenset):
            def __and__(self, other):
                return frozenset(self)

            __rand__ = __and__

        for held in (Uncut({"read", "manage"}), {"read": False}.keys()):
            auth = Authorizer(scope_of=lambda method: "manage" if method == "m" else "read",
                              credentials=self.store(held))
            with self.assertLogs("recursion_core.control.scopes", "ERROR"):
                for method in ("m", "r"):
                    self.assertEqual(auth(self.PLUGIN, method, {}), ("scope_refused", "credentials_unavailable"))
        plain = Authorizer(scope_of=lambda method: "read", credentials=self.store({"read", "manage"}))
        self.assertEqual(plain.held(self.PLUGIN), {"read"})

    def test_a_row_is_read_as_its_text_whatever_it_compares_equal_to(self) -> None:
        for scope, verdict in ((Twin("manage", "read"), "needs_manage"), (Twin("nothing", "read"), "scope_unknown")):
            auth = Authorizer(scope_of=lambda method, scope=scope: scope)
            self.assertEqual(auth(self.PAGE, "workspace.publish", {}), ("scope_refused", verdict))

    def test_a_run_is_not_owned_by_a_name_that_only_compares_equal(self) -> None:
        runs = {"r": {"launch": {"owner": Twin("beta", "alpha"), "session_id": Twin("s2", "s1")}},
                "mine": {"launch": {"owner": "alpha", "session_id": "s1"}}}
        auth = Authorizer(scope_of=lambda method: "run", credentials=self.store(frozenset({"run"})),
                          run_record=runs.get)
        self.assertEqual(auth(self.PLUGIN, "run.stop", {"run_id": "r"}), ("scope_refused", "run_not_owned"))
        self.assertEqual(auth(self.SESSION, "run.stop", {"run_id": "r"}), ("scope_refused", "run_outside_session"))
        for principal in (self.PLUGIN, self.SESSION):
            self.assertIsNone(auth(principal, "run.stop", {"run_id": "mine"}))


# -- the run registry -------------------------------------------------------------------------------------------
def run(run_id="r", **fields) -> dict:
    return {"run_id": run_id, "tenant": "t", "state": "running", "cgroup": f"/cg/{run_id}", **fields}


def stopping(row: dict, **proof) -> dict:
    """``row`` with a stop whose attestation covers it, but for what ``proof`` replaces."""

    attestation = {"proof": "empty", "cgroup": row["cgroup"], "cgroup_marker": row["cgroup_marker"],
                   "member_ids": sorted(member["member_id"] for member in row["members"]),
                   "generation": row["generation"]}
    return {**row, "state": "stopped", "stop_attestation": {**attestation, **proof}}


class RegistryTests(unittest.TestCase):
    def test_one_key_given_as_a_str_is_not_locked_letter_by_letter(self) -> None:
        table = OwnerLockTable()
        for keys in ("run-1", b"run-1"):
            with self.assertRaises(ValueError):
                table.acquire("owner", keys)
        self.assertEqual(table.held_keys(), [])

    def test_a_run_id_that_is_not_a_str_is_refused_and_listings_go_on(self) -> None:
        registry = InMemoryRunRegistry([run()])
        for bad in (5, None, ("r",)):
            with self.subTest(run_id=bad):
                with self.assertRaises(ValueError):
                    registry.put(run(bad))
                with self.assertRaises(ValueError):
                    InMemoryRunRegistry([run(bad)])
        self.assertEqual([row["run_id"] for row in registry.list()], ["r"])

    def test_a_member_is_a_named_id_and_the_pid_of_one_process(self) -> None:
        registry = InMemoryRunRegistry([run()])
        for pid in (0, -1, 1 << 32, HUGE, True):
            with self.assertRaises(JoinRefused):
                registry.join_member("r", 1, "m", pid)
        for members in ([{"pid": 7}], [{"member_id": 3, "pid": 7}], [{"member_id": "", "pid": 7}],
                        [{"member_id": "m", "pid": -1}], 7, {"m": 7}):
            with self.subTest(members=members):
                with self.assertRaises(JoinRefused):
                    registry.put(run("new", members=members))
                with self.assertRaises(JoinRefused):
                    InMemoryRunRegistry([run("old", members=members)])
        self.assertIsNone(registry.get("new"))
        self.assertEqual(registry.join_member("r", 1, "m", (1 << 32) - 1)["generation"], 2)

    def test_a_negative_limit_does_not_page_from_the_end(self) -> None:
        registry = InMemoryRunRegistry([run(f"r{n}") for n in range(9)])
        for limit in (-2, -5, True, 2.0):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                registry.list_page(None, limit)
        self.assertEqual(registry.list_page(None, -1), (True, []))
        self.assertEqual(len(registry.list_page(None, 2)[1]), 3)

    def test_only_an_exact_false_shows_a_process_is_gone(self) -> None:
        for answer in (None, 0, ""):
            registry = InMemoryRunRegistry([run(members=[{"member_id": "m", "pid": 7}])],
                                           processes=lambda pid, answer=answer: answer)
            with self.subTest(answer=answer):
                with self.assertRaises(StopUnattested) as caught:
                    registry.put(stopping(registry.get("r")))
                self.assertEqual(caught.exception.reason, "member_alive")
                self.assertEqual(registry.reap_orphans(lambda pid, answer=answer: answer), [])
        self.assertEqual(len(registry.reap_orphans(lambda pid: False)), 1)

    def test_the_process_table_may_read_the_registry_while_a_stop_is_proved(self) -> None:
        seen = []
        registry = InMemoryRunRegistry(
            [run(members=[{"member_id": "m", "pid": 7}])],
            processes=lambda pid: seen.append(registry.get("r")["state"]) or False)
        stopped = finishes(self, lambda: registry.put(stopping(registry.get("r"))))
        self.assertEqual((stopped["state"], stopped["members"], seen), ("stopped", [], ["running"]))

    def test_a_member_that_joins_while_a_stop_is_proved_makes_the_stop_stale(self) -> None:
        joined = []

        def table(pid: int) -> bool:
            if not joined:
                joined.append(registry.join_member("r", 1, "late", 8))
            return False

        registry = InMemoryRunRegistry([run(members=[{"member_id": "m", "pid": 7}])], processes=table)
        with self.assertRaises(StaleGeneration):
            finishes(self, lambda: registry.put(stopping(registry.get("r"))))
        row = registry.get("r")
        self.assertEqual((row["state"], [member["member_id"] for member in row["members"]]), ("running", ["late", "m"]))

    def test_a_proof_word_or_a_cgroup_that_is_not_text_attests_nothing(self) -> None:
        registry = InMemoryRunRegistry([run(), run("odd", cgroup=["not", "a", "path"])], processes=lambda pid: False)
        for row, proof in ((registry.get("r"), Twin("populated", "empty")), (registry.get("odd"), "empty")):
            row.setdefault("cgroup_marker", None)
            with self.subTest(run=row["run_id"]):
                with self.assertRaises(StopUnattested):
                    registry.put(stopping(row, proof=proof))
                self.assertEqual(registry.get(row["run_id"])["state"], "running")

    def test_a_stopped_snapshot_with_unreadable_member_ids_is_a_typed_refusal(self) -> None:
        row = {**run(), "generation": 1, "cgroup_marker": "cg-1", "members": []}
        for ids, members in (([["m"]], []), ([5], []), (["m"], [{"member_id": ["m"], "pid": 7}])):
            with self.subTest(ids=ids), self.assertRaises(StopUnattested):
                InMemoryRunRegistry([{**stopping(row, member_ids=ids), "members": members}],
                                    processes=lambda pid: False)

    def test_a_record_that_changes_while_it_is_stored_cannot_reopen_a_stop(self) -> None:
        registry = InMemoryRunRegistry([run()])
        registry.put(stopping(registry.get("r")))
        record = {"note": None, **registry.get("r")}

        class Meanwhile:                            # stands for another thread that writes to the caller's dict
            def __deepcopy__(self, memo) -> str:
                record["state"] = "running"
                return "copied"

        record["note"] = Meanwhile()
        with self.assertRaises(StaleGeneration):
            registry.put(record)
        self.assertEqual(registry.get("r")["state"], "stopped")

    def test_a_tenant_that_cannot_be_a_key_does_not_leave_a_half_stored_run(self) -> None:
        registry = InMemoryRunRegistry([run()])
        key = {"client_key": "k"}
        stored = registry.put({**registry.get("r"), "tenant": ["t"], "start_key": key})
        self.assertEqual((stored["generation"], registry.get("r")), (2, stored))
        registry.put(run("one", tenant=1, start_key=key))
        self.assertIsNone(registry.find_start(True, "k"))           # 1 and True are one key of a dict
        registry.put(run("two", start_key=key))
        self.assertEqual(registry.find_start("t", "k")["run_id"], "two")

    def test_a_marker_of_a_loaded_run_is_never_given_to_a_later_cgroup(self) -> None:
        registry = InMemoryRunRegistry([run("a"), run("b", cgroup_marker="cg-2")])
        moved = registry.put({**registry.get("b"), "cgroup": "/cg/other", "cgroup_marker": None})
        supplied = registry.put({**registry.get("a"), "cgroup": "/cg/third", "cgroup_marker": "cg-9"})
        late = [registry.put(run(f"n{n}"))["cgroup_marker"] for n in range(8)]
        markers = ["cg-2", moved["cgroup_marker"], supplied["cgroup_marker"], *late]
        self.assertEqual(len(set(markers)), len(markers), markers)


# -- the operator reads -----------------------------------------------------------------------------------------
class ReadTests(unittest.TestCase):
    @staticmethod
    def read(source: dict, **kwargs) -> dict:
        return OperatorReads({"positions": lambda: {"venue": "paper", "rows": [], **source}}, **kwargs).call(POSITIONS)

    def test_a_clock_past_a_floats_range_dates_nothing_and_raises_nothing(self) -> None:
        for source in ({}, {"rows": 5}):
            answer = self.read(source, clock=lambda: 10 ** 400)
            self.assertIsNone(answer["served_at"])
            self.assertEqual(answer["code"], "source_invalid" if source else "ok")

    def test_a_value_no_strict_reader_takes_back_withholds_the_read(self) -> None:
        for value in (HUGE, -HUGE, "\ud800", "ok\udfff"):
            answer = self.read({"rows": [{"a": 1}, {"a": value}]})
            self.assertEqual((answer["code"], answer["detail"]), ("row_invalid", "row 1: value_type"))
        for source, detail in (({"extra": {"note": ["\ud800"]}}, "extra"), ({"empty_reason": "\udc00"}, "empty_reason")):
            answer = self.read(source)
            self.assertEqual((answer["code"], answer["detail"]), ("source_invalid", detail))
        row = {"a": "\u00e9\U0001f600", "b": 1 << 256}
        self.assertEqual(self.read({"rows": [row]})["result"]["positions"], [{**row, "venue": "paper"}])

    def test_two_keys_that_become_one_are_refused_not_collapsed(self) -> None:
        answer = self.read({"extra": {"by_id": {1: "a", "1": "b"}}})
        self.assertEqual((answer["code"], answer["detail"], answer["result"]), ("source_invalid", "extra", {}))
        self.assertEqual(self.read({"extra": {"by_id": {1: "a"}}})["result"]["by_id"], {"1": "a"})
        for profile in ({"ids": {1: "a", "1": "b"}}, {"name": "\ud800"}):
            with self.assertRaises(ValueError):
                OperatorReads(profile=profile)


class Conn:
    """A connected socket in memory: ``chunks`` are what ``recv`` gives; the timeout rule is the real one."""

    def __init__(self, chunks=()) -> None:
        self.chunks, self.sent, self.closed = list(chunks), b"", 0

    def settimeout(self, value) -> None:
        if value != value:
            raise ValueError("Invalid value NaN (not a number)")
        if value > 2147483:
            raise OverflowError("timeout doesn't fit into C timeval")

    def connect(self, path) -> None:
        pass

    def setblocking(self, flag) -> None:
        pass

    def send(self, data) -> int:
        self.sent += bytes(data)
        return len(data)

    sendall = send

    def recv(self, size: int) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""

    def close(self) -> None:
        self.closed += 1


class Listener(Conn):
    def bind(self, path) -> None:
        pass

    def listen(self, backlog) -> None:
        pass

    def accept(self):
        time.sleep(0.005)
        raise TimeoutError


class Met:
    """An attribute whose first two readers meet, each with the value it read, before either goes on."""

    def __set_name__(self, owner, name: str) -> None:
        self.name = "_met" + name

    def __get__(self, server, owner=None):
        value = getattr(server, self.name)
        gate = getattr(server, "gates", {}).get(self.name)
        if gate is not None:
            with contextlib.suppress(threading.BrokenBarrierError):
                gate.wait(0.5)                      # alone, as it should be: the wait ends and nothing is lost
        return value

    def __set__(self, server, value) -> None:
        setattr(server, self.name, value)


class MetServer(transport.OperatorReadsServer):
    _listener, _start_lock = Met(), Met()


class SocketTests(unittest.TestCase):
    LOCK = (-1, (0, 0))

    def client(self, conn: Conn, timeout) -> dict:
        with mock.patch.multiple(transport, _AF_UNIX=1, _SO_PEERCRED=17, _getuid=lambda: 7, _peer_uid=lambda sock: 7,
                                 socket=SimpleNamespace(socket=lambda *a: conn, SOCK_STREAM=1)):
            return transport.OperatorReadsClient("/x.sock", timeout_s=timeout).call(POSITIONS)

    def served(self, server) -> tuple[Listener, list]:
        """``server`` as a start leaves it, without a socket: its listener, and the start locks it lets go."""

        listener, released = Listener(), []
        server._listener, server._start_lock, server._path = listener, self.LOCK, "/nonexistent/w4bd/x.sock"
        patch = mock.patch.object(transport, "_release_start_lock", lambda path, held: released.append(held))
        self.enterContext(patch)
        return listener, released

    def test_a_server_is_built_with_a_count_and_seconds_a_socket_can_wait(self) -> None:
        for kwargs in ({"read_deadline_s": NAN}, {"read_deadline_s": INF}, {"read_deadline_s": 3e6},
                       {"read_deadline_s": True}, {"max_connections": True}, {"max_connections": 2.5}):
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                transport.OperatorReadsServer(OperatorReads(), **kwargs)

    def test_a_timeout_no_socket_takes_is_not_delivered_not_unknown(self) -> None:
        for timeout in (10 ** 400, 3e6, True, NAN, "5"):
            conn = Conn([b'{"code":"ok"}\n'])
            reply = self.client(conn, timeout)
            self.assertEqual((reply["delivered"], reply["detail"], conn.sent), (False, "timeout_invalid", b""))
        self.assertEqual(self.client(Conn([b'{"code":"ok"}\n']), 5), {"code": "ok"})

    def test_a_reply_whose_last_chunk_ends_past_the_cap_is_too_large(self) -> None:
        for over, code in ((1, "control_api_unavailable"), (0, "ok")):
            head, tail = b'{"code":"ok","pad":"', b'"}\n'
            pad = b"x" * (transport.MAX_REPLY_BYTES + over - len(head) - len(tail))
            reply = self.client(Conn([head + pad[:-9], pad[-9:] + tail]), 5.0)
            self.assertEqual((reply["code"], reply.get("detail")), (code, "reply_too_large" if over else None))

    def test_a_peer_uid_is_exactly_an_int(self) -> None:
        for uid, same in ((7.0, False), (mock.ANY, False), (7, True)):
            server = transport.OperatorReadsServer(OperatorReads(), peer_uid=lambda conn, uid=uid: uid)
            conn, served = Conn(), threading.Event()

            def accept(server=server, conn=conn):
                server._stop.set()
                return conn, None

            server._uid, server._listener = 7, SimpleNamespace(accept=accept)
            server._serve = lambda conn, served=served: served.set()
            server._accept_loop()
            with self.subTest(uid=repr(uid)):
                self.assertEqual(served.wait(WAIT_S if same else 0.05), same)
                self.assertEqual(b"peer_refused" in conn.sent, not same)

    def test_two_closes_at_once_let_go_of_the_listener_and_the_lock_once(self) -> None:
        server = MetServer(OperatorReads())
        listener, released = self.served(server)
        server.gates = {name: threading.Barrier(2) for name in ("_met_listener", "_met_start_lock")}
        threads = [threading.Thread(target=server.close, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT_S)
        self.assertEqual((listener.closed, released), (1, [self.LOCK]))

    def test_a_source_that_closes_its_own_server_leaves_no_lock_behind(self) -> None:
        server = transport.OperatorReadsServer(OperatorReads())
        listener, released = self.served(server)
        server._workers = [threading.current_thread()]              # the caller is the connection being answered
        server.close()
        self.assertEqual((listener.closed, released), (1, [self.LOCK]))

    def test_a_close_during_a_start_undoes_what_the_start_made(self) -> None:
        server = transport.OperatorReadsServer(OperatorReads(), "/run/w4bd/x.sock")
        listener, released, closer = Listener(), [], threading.Thread(target=server.close, daemon=True)

        def secure_dir(directory, uid) -> None:
            closer.start()
            closer.join(0.3)                        # a close that does not wait for this start is over by now

        node = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=7, st_dev=1, st_ino=2)
        fake_os = SimpleNamespace(path=posixpath, umask=lambda mask: 0, chmod=lambda path, mode: None,
                                  lstat=lambda path: node, unlink=lambda path: None)
        with mock.patch.multiple(
                transport, _AF_UNIX=1, _SO_PEERCRED=17, fcntl=object(), os=fake_os, _getuid=lambda: 7,
                _secure_dir=secure_dir, _take_start_lock=lambda path, uid: self.LOCK, _clear_stale=lambda path: None,
                _release_start_lock=lambda path, held: released.append(held),
                socket=SimpleNamespace(socket=lambda *a: listener, SOCK_STREAM=1, SHUT_RDWR=2)):
            server.start()
            closer.join(WAIT_S)
            self.assertEqual((listener.closed, released), (1, [self.LOCK]))


# -- the resident client ----------------------------------------------------------------------------------------
class Daemon(Conn):
    """A connection to a daemon that answers each whole frame; ``cut`` raises after that many bytes of one."""

    def __init__(self, answer=None, cut: int | None = None) -> None:
        super().__init__()
        self.answer, self.cut, self.inbox, self.seen = answer, cut, b"", []

    def send(self, data) -> int:
        if self.cut is not None:
            if self.inbox:
                raise KeyboardInterrupt
            data = bytes(data)[:self.cut]
        self.inbox += bytes(data)
        while len(self.inbox) >= HEADER.size:
            (length,) = HEADER.unpack(self.inbox[:HEADER.size])
            if len(self.inbox) < HEADER.size + length:
                break
            message = json.loads(self.inbox[HEADER.size:HEADER.size + length])
            self.inbox = self.inbox[HEADER.size + length:]
            self.seen.append(message)
            reply = {"ok": True, "result": {"code": "ok"}, "id": message["id"], **(self.answer or {})}
            self.chunks.append(encode_frame(reply))
        return len(data)

    def recv(self, size: int) -> bytes:
        chunk = self.chunks.pop(0) if self.chunks else b""
        if len(chunk) > size:
            self.chunks.insert(0, chunk[size:])
        return chunk[:size]


class ResidentTests(unittest.TestCase):
    @staticmethod
    def api(*conns, uid: int = 7, **kwargs) -> ResidentAPI:
        waiting = list(conns)
        options = {"connect": lambda path, timeout_s: waiting.pop(0), "expected_uid": 7,
                   "peer_uid_check": lambda sock: SimpleNamespace(uid=uid, pid=1), "epoch_of": lambda path: (1, 2, 3)}
        return ResidentAPI("/run/x.sock", **{**options, **kwargs})

    def test_a_timeout_no_socket_takes_is_refused_when_the_client_is_made(self) -> None:
        for timeout in (NAN, INF, 0, -1, True, None, "5", 3e6, 10 ** 400):
            with self.subTest(timeout=str(timeout)[:9]), self.assertRaises(ValueError):
                self.api(timeout_s=timeout)
        self.assertEqual(self.api(Daemon(), timeout_s=5).call("ping"), {"code": "ok"})

    def test_a_request_cut_short_never_shares_its_connection_with_the_next(self) -> None:
        cut, fresh = Daemon(cut=5), Daemon()
        api = self.api(cut, fresh)
        with self.assertRaises(KeyboardInterrupt):
            api.call("run.stop", {"run_id": "a"})
        self.assertEqual((cut.closed, len(cut.inbox)), (1, 5))
        self.assertEqual(api.call("ping"), {"code": "ok"})
        self.assertEqual([message["method"] for message in fresh.seen], ["ping"])

    def test_a_reply_id_is_exactly_the_int_that_was_sent(self) -> None:
        for wrong in (1.0, True, "1"):
            reply = self.api(Daemon({"id": wrong})).call("ping")
            self.assertEqual((reply["delivered"], reply["detail"]), ("unknown", "request:FrameError"))

    def test_params_are_sent_by_what_they_hold_not_by_their_truth_value(self) -> None:
        class SaysEmpty(dict):
            def __bool__(self) -> bool:
                return False

        daemon = Daemon()
        self.api(daemon).call("run.stop", SaysEmpty(run_id="a"))
        self.assertEqual(daemon.seen[0]["params"], {"run_id": "a"})

    def test_params_whose_reading_raises_or_calls_back_are_typed_and_do_not_deadlock(self) -> None:
        class Params(Mapping):
            def __init__(self, body) -> None:
                self.body = body

            def __iter__(self):
                self.body()
                return iter(())

            def __len__(self) -> int:
                return 1

            def __getitem__(self, key):
                raise KeyError(key)

        def broken() -> None:
            raise RuntimeError("unreadable")

        reply = self.api().call("ping", Params(broken))
        self.assertEqual((reply["delivered"], reply["detail"]), (False, "not_sent:params_not_object"))
        api, inner = self.api(Daemon()), []
        self.assertEqual(finishes(self, lambda: api.call("ping", Params(lambda: inner.append(api.call("ping"))))),
                         {"code": "ok"})
        self.assertEqual(inner, [{"code": "ok"}])

    def test_a_path_no_address_can_carry_and_a_close_that_fails_stay_typed(self) -> None:
        def connect(path, timeout_s):
            "\ud800".encode("utf-8")

        reply = self.api(connect=connect).call("ping")
        self.assertEqual((reply["delivered"], reply["detail"]), (False, "connect:UnicodeEncodeError"))
        foreign = Daemon()
        foreign.close = mock.Mock(side_effect=OSError)
        reply = self.api(foreign, uid=8).call("ping")
        self.assertEqual((reply["delivered"], reply["detail"]), (False, "connect:PeerRefused"))
        self.assertEqual(foreign.seen, [])


if __name__ == "__main__":
    unittest.main()
