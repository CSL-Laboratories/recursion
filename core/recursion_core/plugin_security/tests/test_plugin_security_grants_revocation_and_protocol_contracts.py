"""Contracts of the plugin boundary: core requests, grants, manifest policy, revocation and descriptor hand-over.

A keyed hash stands in for ``cryptography`` where the core checks a signature, and the hand-over runs on a fake
operating system in memory: no socket, process or descriptor of this host is used; stores are temporary files.
"""

from __future__ import annotations

import errno
import itertools
import os
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256, sha512
from types import SimpleNamespace as Fake
from unittest import mock

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_security import (
    PROTOCOL, CoreHealth, Grant, PluginLoader, Refused, ReservedEffects, TrustStore, authority, canonical,
    create_revocation_store, handover, loader, manifest, parse_manifest,
)
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests import support
from recursion_core.plugin_security.tests.support import effect, manifest_bytes, profile

GRACE = 30  # seconds a broken build may block a thread before its test fails; a correct one never waits this long
ME, SOURCE, DIGEST = "demo.plugin", support.PLUGIN_SOURCE, sha256(support.PLUGIN_SOURCE).hexdigest()
POISONED, NOT_DURABLE = "core_poisoned_restart_required", "revocation_not_durable"
PUBLIC, OTHER_PUBLIC = "ab" * 32, "cd" * 32
KID, OTHER_KID = key_id(PUBLIC), key_id(OTHER_PUBLIC)
LAST, NUMBERS = 2 ** 63 - 1, itertools.count(100)  # the largest generation the store can hold; fresh numbers


def sign(public: str, message: bytes) -> str:
    return sha512(bytes.fromhex(public) + message).hexdigest()


def stand_in_key() -> Fake:
    public = sha256(b"key %d" % next(NUMBERS)).hexdigest()
    return Fake(public=public, sign=lambda message: sign(public, message))


def outcome(call, *args, **kwargs):
    """``("ok", value)``, or the refusal's code and detail, so a wrong result is always a failed comparison."""
    try:
        return "ok", call(*args, **kwargs)
    except Refused as exc:
        return exc.code, exc.detail
    except Exception as exc:  # noqa: BLE001 - an untyped error is a result to compare too
        return type(exc).__name__, str(exc)


def play(step):
    """A scripted step: called if it can be, raised if it is an error, else the answer."""
    step = step() if callable(step) else step
    if isinstance(step, BaseException):
        raise step
    return step


def together(calls: list) -> list:
    """The outcome of every call, all let go at once by a barrier, each on a thread of its own."""
    gate = threading.Barrier(len(calls))
    with ThreadPoolExecutor(len(calls)) as pool:
        return list(pool.map(lambda call: (gate.wait(GRACE), outcome(call))[1], calls))


class WatchedLock:
    """A lock that says, through ``settled``, when a thread has to wait for it."""
    def __init__(self, inner) -> None:
        self.inner, self.settled, self.release = inner, threading.Event(), inner.release

    def acquire(self) -> bool:
        return self.inner.acquire(False) or self.settled.set() or self.inner.acquire(True, GRACE)
    def __exit__(self, *exc) -> None: self.release()
    __enter__ = acquire


class Racer(threading.Thread):
    """``call`` on its own thread; ``waits`` answers once it is blocked on ``lock`` (True) or done (False)."""
    def __init__(self, lock: WatchedLock, call, *args) -> None:
        super().__init__()
        self.lock, self.call, self.result = lock, (call, *args), None
        self.start()

    def run(self) -> None:
        self.result = outcome(*self.call)
        self.lock.settled.set()
    def waits(self) -> bool: return self.lock.settled.wait(GRACE) and self.result is None
    def answer(self): return self.join(GRACE) or self.result


class World(support.World):
    """The whole core with one signed plugin loaded, holding read, propose and order, and its run bound."""
    def __init__(self, test: unittest.TestCase) -> None:
        super().__init__(test)
        self.load()
        self.bind()

    def ask(self, caller: str | None, op: str, **args) -> str:
        answer = self.call(self.core.client_for(caller), op, **args)
        return "ok" if answer["ok"] else answer["refusal"]["code"]

    def revoke(self) -> str: return self.ask("host", "key.revoke", key_id=key_id(self.developer.public))
    def charges(self): return sum(self.authority._db.execute("SELECT amount_minor FROM charges").fetchall(), ())


class Case(unittest.TestCase):
    def setUp(self) -> None:
        verify = {"verify": lambda public, signature, message: signature == sign(public, message)}
        for target, values in ((support, {"Key": stand_in_key}), (manifest, verify), (authority, verify)):
            self.patch(target, **values)

    def patch(self, target, **values) -> None: self.enterContext(mock.patch.multiple(target, **values))
    def store(self) -> str:
        create_revocation_store(path := os.path.join(support.temp_dir(self), "revoked.db"))
        return path

    def trust(self, path=None, keys=(PUBLIC,), **kwargs) -> TrustStore:
        store = TrustStore({key: key for key in keys}, revocation_store=path, **kwargs)
        self.addCleanup(store.close)
        return store


class ProtocolTests(Case):
    def test_only_one_exact_canonical_object_is_a_request_and_a_refusal_is_only_a_code(self):
        world, refusal = World(self), b'{"ok":false,"protocol":"csl-core/v0","refusal":{"code":"%s"}}'
        good = {"protocol": "csl-core/v0", "op": "plugin.permissions", "args": {"plugin_id": ME}}
        raw = canonical(good)
        frames = {
            "noncanonical_value": (
                raw.decode(), bytearray(raw), b"", raw + b"\n", raw.replace(b":", b": ", 1), b"\xef\xbb\xbf" + raw,
                raw[:-1] + b',"protocol":"csl-core/v0"}', raw.replace(b'"demo.plugin"', b"1.0")),
            "protocol_request_invalid": map(canonical, (
                [good], None, {**good, "caller": "host"}, {**good, "protocol": "csl-core/v1"}, {**good, "args": [ME]},
                *({k: v for k, v in good.items() if k != gone} for gone in good))),
            "protocol_unknown_op": (canonical({**good, "op": op}) for op in (
                "", None, "plugin_permissions", "plugin.permissions ", "Plugin.permissions", "handle")),
            "protocol_args_invalid": (canonical({**good, "args": args}) for args in (
                {}, {"Plugin_id": ME}, {"plugin_id": ME, "caller": "host"}))}
        with mock.patch.object(world.loader, "permissions", return_value=("read",)) as reached:
            for code, frame in ((code, frame) for code in frames for frame in frames[code]):
                self.assertEqual(refusal % code.encode(), world.core.handle(ME, frame), frame)
            self.assertEqual([], reached.mock_calls)
            self.assertEqual(b'{"ok":true,"protocol":"csl-core/v0","result":{"permissions":["read"]}}',
                             world.core.handle(ME, raw))
            for error, code in ((ValueError("secret"), b"core_internal_error"), (Refused("typed", "secret"), b"typed")):
                reached.side_effect = error
                self.assertEqual(refusal % code, world.core.handle(ME, raw))

    def test_host_operations_answer_to_the_host_alone(self):
        world, ops = World(self), [op for op, spec in PROTOCOL["ops"].items() if spec["caller"] == "host"]
        self.assertEqual(6, len(ops), ops)
        for op in ops:
            args = dict.fromkeys(PROTOCOL["ops"][op]["args"])
            for caller in (ME, "Host", "host ", "", None):
                self.assertEqual("host_only", world.ask(caller, op, **args), (op, caller))
            self.assertNotEqual("host_only", world.ask("host", op, **args), op)
            with mock.patch.object(world.loader, "artifact", return_value=DIGEST):  # a plugin named "host"
                self.assertEqual("host_only", world.ask("host", op, **args), op)

    def test_checks_run_in_the_published_order_and_an_early_refusal_spends_nothing(self):
        def both(approval_id):
            return (world.ask(caller[-1], "effect.request", effect=sent),
                    world.ask(caller[-1], "effect.authorize", effect=sent, approval_id=approval_id, authority=None))
        world, sent, caller = World(self), effect(), [ME]
        approval = world.approve(sent)
        self.assertEqual([("ok", "approval_required")] * 2, [both("apr_none"), both(["unhashable"])])
        for fault, code in (  # each is added on top of those before it, and each time the newest is the answer
                (lambda: world.breaker.report("conn-a", "plan_limit"), "connection_tripped"),
                (lambda: world.breaker.fault_run("run-1"), "run_faulted"), (world.revoke, "permission_required"),
                (lambda: sent.update(kind="ship.now"), "effect_kind_unmapped"),
                (lambda: caller.append("other.plugin"), "caller_not_effect_plugin"),
                (lambda: sent.update(amount_minor=-1), "effect_amount"), (lambda: world.health.poison("x"), POISONED)):
            fault()
            self.assertEqual((code, code), both(approval))
        self.assertEqual(("ok", ()), (outcome(world.gate.take, approval, effect())[0], world.charges()))

    def test_a_halt_between_the_approval_and_the_commit_wins(self):
        def trip(world, connection="conn-a", reset=True):
            world.ask("host", "breaker.report", connection=connection, event_type="rate_limit")
            if reset:
                lease = world.call(world.host, "breaker.probe_begin", connection=connection)["result"]["lease"]
                world.ask("host", "breaker.probe_reset", connection=connection, lease=lease, probe_ok=True)
                self.assertFalse(world.breaker.tripped(connection))
        def veto(world):
            again = world.call(world.plugin, "effect.request", effect=wanted)["result"]
            world.ask(ME, "approval.decide", credential=support.OPERATOR_TOKEN, decision="veto", **again)
        for halt, *codes in (
                (lambda w: w.ask("host", "run.fault", run_id="run-1"), "run_faulted", "run_faulted"),
                (lambda w: trip(w, reset=False), "connection_tripped", "connection_tripped"),
                (trip, "connection_tripped", "connection_tripped"), (lambda w: trip(w, "conn-b"), "ok", "ok"),
                (veto, "approval_vetoed", "approval_vetoed"), (World.revoke, "permission_required", "ok"),
                (lambda w: w.health.poison("test"), POISONED, POISONED)):
            for kind, code in zip(("order.submit", "note.write"), codes):
                world, wanted = World(self), effect(kind=kind)
                approval, take = world.approve(wanted), world.gate.take
                world.gate.take = lambda *args: (take(*args), halt(world))[0]
                self.assertEqual(code, world.ask(ME, "effect.authorize", effect=wanted, approval_id=approval,
                                                 authority=profile(world.installer)), (kind, codes))
                self.assertEqual((1_000,) if (code, kind) == ("ok", "order.submit") else (), world.charges())
                self.assertEqual("approval_replayed", outcome(take, approval, wanted)[0])

    def test_a_halt_is_in_force_at_once_but_answered_only_after_a_commit_under_way(self):
        world, conn = World(self), {"connection": "conn-a"}
        fence, gate, breaker, trust = world.core.commit_fence, world.gate, world.breaker, world.loader._trust
        one, two = ({**world.call(world.plugin, "effect.request", effect=effect(amount=n))["result"],
                     "credential": support.OPERATOR_TOKEN} for n in (1, 2))
        inner, kid, tripped = fence._lock, key_id(world.developer.public), breaker.tripped
        for op, args, waits, in_force in (
                ("breaker.report", {**conn, "event_type": "core_timeout"}, False, lambda: not tripped("conn-a")),
                ("approval.decide", {**two, "decision": "approve"}, False, lambda: not gate.is_vetoed(two["digest"])),
                ("approval.decide", {**one, "decision": "veto"}, True, lambda: gate.is_vetoed(one["digest"])),
                ("breaker.report", {**conn, "event_type": "plan_limit"}, True, lambda: tripped("conn-a")),
                ("run.fault", {"run_id": "run-1"}, True,
                 lambda: outcome(breaker.check, "run-1", "conn-a", ME)[0] == "run_faulted"),
                ("key.revoke", {"key_id": kid}, True, lambda: world.loader.permissions(ME) == ("read", "propose")),
                ("key.revoke", {"key_id": kid}, True, lambda: trust.generation(kid) == 2)):
            fence._lock, answer = WatchedLock(inner), NOT_DURABLE if trust.generation(kid) else "ok"
            with fence:
                racer = Racer(fence._lock, lambda: world.ask("host", op, **args))
                seen = racer.waits(), in_force()
            self.assertEqual(((waits, True), ("ok", answer)), (seen, racer.answer()), (op, args))
            if op == "key.revoke":
                trust._db.close()  # the next one cannot be written, and is a halt all the same

    def test_racing_authorizations_never_overspend_one_budget(self):
        world, orders = World(self), [effect(amount=1_500 + n) for n in range(8)]
        envelope, approvals = profile(world.installer, total=10_000), [world.approve(order) for order in orders]
        answers = together([lambda pair=pair: world.authorize(*pair, envelope) for pair in zip(orders, approvals)])
        self.assertEqual(["budget_total_exceeded"] * 2, [a["refusal"]["code"] for _, a in answers if not a["ok"]])
        self.assertEqual([order["amount_minor"] for order, (_, answer) in zip(orders, answers) if answer["ok"]],
                         sorted(world.charges()))


class GrantAndManifestTests(Case):
    def test_every_combination_of_binding_and_revocation_follows_the_rules(self):
        asked = parse_manifest(manifest_bytes(PUBLIC, permissions=("read", "network", "credential", "order"),
                                              network=["a.example"], credentials=["fake:key"]))
        granted, some = ("order", "credential", "panel", "read"), ("read", "credential")
        for made_for, trust, signer, bound, after, cited, acknowledged, revoked in itertools.product(
                ((ME, DIGEST), ("demo.other", DIGEST), (ME, "0" * 64)), ("signed", "unsigned"), (KID, None),
                (None, KID, OTHER_KID), (None, KID, OTHER_KID), (None, 1, 2, True), (False, True),
                (None, 1, 2, "unstated")):
            grant = Grant(*made_for, signer, granted, acknowledged, after, cited, bound)
            named = bound or (after if signer is None else None)
            covers = after == KID and cited is not True and (cited or 1) == (1 if revoked == "unstated" else revoked)
            expected = next(answer for applies, *answer in (
                (made_for != (ME, DIGEST), (), "grant_artifact_mismatch"),
                (signer != (KID if trust == "signed" else None), (), "grant_signer_mismatch"),
                (named == OTHER_KID, (), "grant_developer_key_mismatch"),
                (signer is None and named is None, (), "grant_developer_key_missing"),
                (trust == "unsigned" and not acknowledged, some, "not_granted", "unsigned_order_requires_manual_grant"),
                (revoked is not None and not covers, some, "not_granted", "signer_key_revoked_order_off"),
                (True, (*some, "order"), "not_granted")) if applies)
            got, dropped = manifest.effective_permissions(
                asked, trust, KID if trust == "signed" else None, grant, None if revoked is None else KID,
                None if revoked == "unstated" else revoked)
            self.assertEqual(expected, [got, *(code for code, _ in dropped)], (trust, grant, revoked))

    def test_which_hosts_and_credentials_a_manifest_can_name(self):
        longest = ".".join(["a" * 63] * 3 + ["b" * 61])
        for permission, field, refused, names in (
                ("network", "network", None, ("a.example", "a.example:1", "a.example:65535", "1a.example:443", longest,
                                              "xn--p1ai.example", "a" * 63 + ".example", longest + ":65535")),
                ("network", "network", "_destinations", (
                    "a.example:0", "a.example:65536", "a.example:080", "a.example:", "A.example", "example", "", 5,
                    "a.example.", "10.0.0.1", "127.1", "0x7f.1", "2130706433", "[::1]", "a..example", "-a.example",
                    "a-.example", "a_b.example", "a" * 64 + ".example", longest + "b", "a.example\n", "*.example",
                    "me@a.example", "a.example/x", "https://a.example")),
                ("credential", "credentials", None, ("ab", "venue:x/y-z_0.1", "a" * 128)),
                ("credential", "credentials", "_refs", ("a", "a" * 129, "Venue:x", "1a", "a b", "ab\n", ":ab", 5))):
            for permissions, values, expected in (
                    *(((permission,), [name], refused) for name in names),
                    ((permission,), [], "_mismatch"), ((), ["aa.example"], "_mismatch")):
                raw = manifest_bytes(PUBLIC, permissions=permissions, **{field: values})
                self.assertEqual("manifest_" + permission + expected if expected else "ok",
                                 outcome(parse_manifest, raw)[0], (permissions, values))

    def test_a_reserved_name_stops_a_fully_granted_plugin_before_its_code(self):
        hosts, prefixes = ["venue.example"], ["venue:"]
        reserved = ReservedEffects(hosts, prefixes)
        hosts.clear(), prefixes.clear()
        for field, permission, named, held, free in (
                ("network", "network", "destination", ("venue.example:443", "a.venue.example", "venue.example"),
                 ("evilvenue.example", "venue.example.net", "venue-example.net:443")),
                ("credentials", "credential", "credential", ("venue:", "venue:key"), ("venue", "my:venue:"))):
            for name, signer in itertools.product(held + free, (KID, None)):
                raw = manifest_bytes(PUBLIC, permissions=(permission,), **{field: sorted(["aa.example", name])})
                grant = Grant(ME, DIGEST, signer, (permission,), developer_key_id=KID)
                loads = PluginLoader(self.trust(), {ME: grant}, reserved, CoreHealth(), support.FakeGilProbe())
                with mock.patch.object(loader, "_compile_artifact", side_effect=loader._compile_artifact) as compiled:
                    got = outcome(loads.load, raw, signer and sign(PUBLIC, raw), SOURCE)
                self.assertEqual((("reserved_" + named, name), 0, ()) if name in held else (got, 1, (permission,)),
                                 (got, compiled.call_count, loads.permissions(ME)), (name, signer))


class Statements:
    """The store's connection, each statement handed to ``hook(number, sql, run)``, which runs it, or does not."""
    def __init__(self, db, hook) -> None: self.db, self.hook, self.count = db, hook, itertools.count(1)
    def execute(self, sql, *args): return self.hook(next(self.count), sql, lambda: self.db.execute(sql, *args))
    def __getattr__(self, name): return getattr(self.db, name)


class RevocationTests(Case):
    def reread(self, path: str, **kwargs):
        code, trust = outcome(self.trust, path, **kwargs)
        return trust.generation(KID) if code == "ok" else code

    def test_a_write_that_fails_at_any_statement_still_revokes_and_never_reuses_a_number(self):
        for step, rollback_fails in itertools.product(range(1, 6), (False, True)):
            path = self.store()
            trust = self.trust(path)
            self.assertEqual(1, trust.revoke(KID))
            self.addCleanup(trust._db.close)
            trust._db = Statements(trust._db, lambda n, sql, run: play(
                sqlite3.OperationalError("disk") if n == step or (rollback_fails and sql == "ROLLBACK") else run()))
            self.assertEqual((NOT_DURABLE, KID), outcome(trust.revoke, KID), (step, rollback_fails))
            self.assertEqual((1, 2, {KID}), (self.reread(path), trust.generation(KID), trust.revoked))
            self.assertEqual((("ok", 3), 3), (outcome(trust.revoke, KID), self.reread(path)), (step, rollback_fails))

    def test_a_damaged_row_is_never_a_floor(self):
        for value, after in ((0, 1), (-5, 1), ("x", 1), (1.5, 1), (LAST, LAST + 1)):
            path, sound = self.store(), LAST if value == LAST else "revocation_store_invalid"
            trust = self.trust(path)
            trust._db.execute("INSERT INTO revoked VALUES (?, ?)", (KID, value))
            self.assertEqual((NOT_DURABLE, after), (outcome(trust.revoke, KID)[0], trust.generation(KID)), value)
            self.assertEqual([(KID, value)], trust._db.execute("SELECT * FROM revoked").fetchall())
            self.assertEqual((sound, sound), (self.reread(path), self.reread(path, read_only=True)), value)

    def test_trust_needs_the_whole_key_its_signature_and_no_revocation(self):
        trust, asked = self.trust(), parse_manifest(manifest_bytes(PUBLIC))
        good, no = sign(PUBLIC, asked.raw), ("unsigned", None)
        self.assertEqual((*no, "signature_invalid"), trust.classify(asked, good[::-1]))
        self.assertEqual((*no, "signer_not_on_trusted_list"), self.trust(keys=()).classify(asked, good))
        with mock.patch.object(manifest, "key_id", return_value=KID):  # two keys, one shortened id
            self.assertEqual((*no, "signer_key_id_collision"), self.trust(keys=[OTHER_PUBLIC]).classify(asked, good))
        for bad in (KID.upper(), KID + "\n", KID[8:], None):
            self.assertEqual(("invalid_key_id", ""), outcome(trust.revoke, bad))
        self.assertEqual((NOT_DURABLE, KID), outcome(trust.revoke, KID))
        self.assertEqual((*no, "signer_key_revoked"), trust.classify(asked, good))

    def test_handles_and_threads_on_one_store_never_share_a_generation(self):
        def between(number, sql, run):  # a second handle and a second thread, once the row to advance has been read
            result = run()
            if sql.startswith("SELECT") and not seen:
                seen.extend((outcome(two.revoke, KID)[0], Racer(one._lock, one.revoke, KID)))
                seen[1].waits()
            return result
        path = self.store()
        one, two = self.trust(path), self.trust(path)
        self.assertEqual([1, 2, 3], [one.revoke(KID), two.revoke(KID), one.revoke(KID)])
        self.assertEqual(3, self.reread(path, revoked_key_ids=frozenset({KID})))
        two._db.execute("PRAGMA busy_timeout=0")
        real, one._lock, seen = one._db, WatchedLock(one._lock), []
        one._db = Statements(real, between)
        self.assertEqual([("ok", 4), NOT_DURABLE, ("ok", 5)], [outcome(one.revoke, KID), seen[0], seen[1].answer()])
        one._db = real
        two._db.execute("PRAGMA busy_timeout=30000")
        results = [got for _, got in together(
            [lambda handle=handle: [handle.revoke(KID) for _ in range(4)] for handle in (one, two) * 4])]
        self.assertEqual((list(range(6, 38)), 37), (sorted(itertools.chain(*results)), self.reread(path)))
        self.assertEqual([sorted(got) for got in results], results)

    def test_a_revoked_key_loses_order_at_once_and_only_a_grant_for_that_revocation_returns_it(self):
        def core(trust, **plugins):
            grants, frames = {}, []
            for name, (public, fields) in plugins.items():
                grants[name] = Grant(name, DIGEST, permissions=asked, unsigned_order_acknowledged=True, **fields)
                raw = manifest_bytes(public, plugin_id=name, permissions=asked)
                frames.append((raw, sign(public, raw), SOURCE))
            return PluginLoader(trust, grants, ReservedEffects(), CoreHealth(), support.FakeGilProbe()), frames
        signed, manual = {"signer_key_id": KID}, {"signer_key_id": None, "developer_key_id": OTHER_KID}
        asked, less = ("read", "order"), ("read",)
        made, frames = core(self.trust(), aa=(PUBLIC, signed), bb=(PUBLIC, signed), cc=(OTHER_PUBLIC, manual))
        self.assertEqual([asked] * 3, [made.load(*frame).permissions for frame in frames])
        self.assertEqual((NOT_DURABLE, KID), outcome(made.revoke_key, KID))  # no store: order is off all the same
        self.assertEqual([less, less, asked], [made.permissions(name) for name in ("aa", "bb", "cc")])
        trust = self.trust(self.store())
        made, (frame,) = core(trust, aa=(PUBLIC, signed))
        made.verify_signed_manifest(*frame[:2])
        trust.revoke(KID)  # past the loader: the verdict it remembers for this manifest must not outlive the key
        loaded = made.load(*frame)
        self.assertEqual(("unsigned", ()), (loaded.trust, loaded.permissions))
        self.assertEqual(([], 2), (made.revoke_key(KID), made.revocation_generation(KID)))
        for cited, expected in ((None, less), (1, less), (2, asked), (3, less)):
            again = {"signer_key_id": None, "order_after_revoked_key": KID, "order_after_revocation_generation": cited}
            self.assertEqual(expected, core(trust, aa=(PUBLIC, again))[0].load(*frame).permissions, cited)


class Kernel:
    """The operating system ``handover`` sees: descriptors, sockets, one scripted channel, a host process, a clock."""
    def __init__(self, test: Case, lacks=("", ""), platform="linux", **facts) -> None:
        def stat(path): return Fake(**dict(zip(("st_dev", "st_ino"), play(self.theirs) if "4242" in path else (4, 1))))
        self.files, self.now, self.wire, self.script = {50: "the host's process"}, 0.0, [], []
        self.fdinfo, self.theirs, self.ended = "Pid:\t4242\n", (4, 1), False
        vars(self).update(facts)
        poll = Fake(register=lambda *args: None, poll=lambda ms: self.spend(max(ms, 1) / 1000) or [1] * self.ended)
        fakes = {
            "socket": Fake(socket=type("Sock", (Sock,), {"kernel": self}), SOCK_STREAM=1, SOL_SOCKET=1, SCM_RIGHTS=7,
                           SHUT_RDWR=2, SO_ACCEPTCONN=30, SO_PEERCRED=17, MSG_DONTWAIT=64, MSG_CMSG_CLOEXEC=128,
                           MSG_CTRUNC=8, CMSG_SPACE=int),
            "os": Fake(dup=lambda fd: self.open(self.files[fd]), close=self.files.pop, fstat=self.files.get, stat=stat,
                       pidfd_open=1, get_blocking=lambda fd: self.files[fd].blocking),
            "select": Fake(POLLIN=1, POLLOUT=4, poll=lambda: poll), "time": Fake(monotonic=lambda: self.now),
            "sys": Fake(platform=platform), "_fdinfo": lambda fd: play(self.fdinfo)}
        vars(fakes.get(lacks[0], self)).pop(lacks[1], None)
        test.patch(handover, **fakes)
        self.table, self.channel = handover.HandoverTable(), self.sock()

    def open(self, file) -> int:
        self.files[fd := next(NUMBERS)] = file
        return fd
    def spend(self, seconds: float) -> None:
        self.now += seconds
        assert self.now < 60, "the hand-over ran far past its cap"
    def sock(self, kind="stream", peer="peer", blocking=True):
        return handover.socket.socket(fileno=self.open(Fake(
            kind=kind, peer=peer, blocking=blocking, cut=False, at_cut=None, number=next(NUMBERS))))

    def offer(self, sock, **kwargs):
        """The hand-over's outcome, and how many descriptors of the core name the connection afterwards."""
        got = outcome(self.table.hand_over, "h", self.channel, sock, b"payload", host_pidfd=50, **kwargs)
        return got, list(self.files.values()).count(sock.conn)


class Sock:
    """``socket.socket`` over ``Kernel``: only what the hand-over uses."""
    def __init__(self, fileno: int) -> None:
        self.fd, self.conn, self.timeout = fileno, self.kernel.files[fileno], None
        self.type = play({"file": OSError("not a socket"), "datagram": 2}.get(self.conn.kind, 1))
    def fileno(self) -> int: return self.fd
    def gettimeout(self): return self.timeout
    def settimeout(self, timeout) -> None: self.timeout, self.conn.blocking = timeout, timeout is None
    def getpeername(self) -> str: return play(self.conn.peer)
    def getsockopt(self, level, name) -> int: return self.conn.kind == "listener"
    def recvmsg(self, size, room, flags): return self.message if flags == 128 else None
    def close(self) -> None: self.kernel.files.pop(self.detach(), None)
    def detach(self) -> int:
        fd, self.fd = self.fd, -1
        return fd
    def shutdown(self, how: int) -> None:
        self.conn.cut = how == 2
        play(self.conn.at_cut)
    def send(self, data: bytes, flags: int) -> int:
        self.kernel.spend(self.timeout or 0)
        return play(self.kernel.script.pop(0)) if self.kernel.script else len(data)
    def sendmsg(self, buffers, rights, flags) -> int:
        conns, sent = [self.kernel.files[fd] for fd in rights[0][2]], self.send(buffers[0], flags)
        return self.kernel.wire.append(conns) or sent


class HandoverTests(Case):
    def test_a_handed_connection_is_kept_once_and_a_cut_ends_it(self):
        kernel = Kernel(self)
        table, socks = kernel.table, [kernel.sock(blocking=n % 2 == 0) for n in range(4)]
        conns = [sock.conn for sock in socks]
        self.assertEqual([(("ok", handover.HandoverResult("handed", n)), 1) for n in (1, 2, 3, 4)],
                         [kernel.offer(sock) for sock in socks])
        self.assertEqual(([[conn] for conn in conns], [(-1, True, False), (-1, False, False)] * 2),
                         (kernel.wire, [(sock.fd, sock.conn.blocking, sock.conn.cut) for sock in socks]))
        self.assertEqual(([False] * 6, False, 0, (1, 2, 3, 4)), (
            [table.cut("h", handle) for handle in (True, 0, "1", 1.0, None, 9)], table.cut("other", 1),
            table.cut_host("other"), table.handed("h")))
        conns[0].at_cut, conns[1].at_cut = OSError(errno.ENOTCONN, "gone"), OSError(errno.EIO, "broken")
        self.assertEqual([("ok", True), ("ok", False)], [outcome(table.cut, "h", 1) for _ in range(2)])
        self.assertEqual([True, False, False, False], [conn.cut for conn in conns])
        self.assertEqual("OSError", outcome(table.cut_host, "h")[0])  # one that fails does not spare the others
        self.assertEqual(([True] * 4, (), 0), ([conn.cut for conn in conns], table.handed("h"), table.cut_host("h")))
        self.assertEqual({50, kernel.channel.fd}, set(kernel.files))

    def test_every_failure_leaves_the_host_nothing_or_a_dead_connection(self):
        unshown, full = ("platform_unsupported", handover.NOT_SHOWN), BlockingIOError()
        gone, unreadable, other, broken = (("handover_refused", reason) for reason in (
            "host_gone", "user_namespace_unreadable", "other_user_namespace", "channel_broken"))
        for expected, *cases in (
                (gone, {"fdinfo": "Pid:\t-1\n"}, {"ended": True}, {"theirs": FileNotFoundError()},
                 {"script": [BrokenPipeError()]}),
                (unreadable, {"fdinfo": "Pid:\t0\n"}, {"theirs": PermissionError()}),
                (other, {"theirs": (4, 2)}, {"theirs": (5, 1)}),
                (unshown, {"fdinfo": "pos:\t0\n"}, {"fdinfo": "Pid:\t4242\nPid:\t1\n"}, {"fdinfo": "Pid:\tself\n"},
                 {"fdinfo": OSError()}, {"platform": "win32"}, {"platform": "darwin"}, {"lacks": ("os", "pidfd_open")},
                 {"lacks": ("socket", "SCM_RIGHTS")}, {"lacks": ("socket", "MSG_CMSG_CLOEXEC")}),
                (broken, {"script": [3, 0]}, {"script": [3, OSError()]}, {"script": [3] + [full] * 99},
                 {"script": [1] + [lambda: kernel.spend(0.1) or 1] * 9}),
                (("MemoryError", ""), {"script": [3, MemoryError()]})):
            for facts in cases:
                kernel = Kernel(self, **facts)
                sock, went = kernel.sock(), len(facts.get("script", ())) > 1  # the descriptor went with the first bytes
                self.assertEqual((expected, 0), kernel.offer(sock), facts)
                self.assertEqual((went, [[sock.conn]] * went, -1, (), True), (
                    sock.conn.cut, kernel.wire, sock.fd, kernel.table.handed("h"), kernel.now < 0.6), facts)
        for cap, own_timeout in ((0.5, None), (0.1, None), (0.5, 10.0), (0, None)):  # full: still the caller's
            kernel = Kernel(self, script=[full] * 999)
            sock, kernel.channel.timeout = kernel.sock(), own_timeout
            self.assertEqual((("ok", handover.HandoverResult("host_slow")), 1), kernel.offer(sock, send_timeout_s=cap))
            self.assertEqual((False, sock.conn, 3), (sock.conn.cut, kernel.files.get(sock.fd), len(kernel.files)))
            self.assertTrue(cap <= kernel.now + 0.001 < cap + 0.05, (cap, own_timeout, kernel.now))
        for facts in ({"kind": "listener"}, {"kind": "datagram"}, {"peer": OSError()}):
            self.assertEqual((("ValueError", "sock must be a connected stream socket"), 1),
                             kernel.offer(kernel.sock(**facts)), facts)

    def test_a_received_message_brings_one_socket_or_leaves_nothing_open(self):
        kernel, one, two = Kernel(self), ["stream"], ["stream"] * 2
        for kinds, flags, timeout, expected, left in (
                ([], 0, None, "ok", []), (one, 0, None, "ok", [True]), (one, 0, 0.5, "ok", [False]),
                (two, 0, None, "descriptor_count", []), (one, 8, None, "control_truncated", []),
                (two, 8, None, "control_truncated", []), (["file"], 0, None, "not_a_socket", [])):
            files = [Fake(kind=kind, blocking=None, number=next(NUMBERS)) for kind in kinds]
            data = b"".join(kernel.open(file).to_bytes(4, "little") for file in files) + b"\x01"
            kernel.channel.message = b"data", [(1, 7, data), (1, 9, data), (2, 7, data)], flags, None
            code, got = outcome(handover.receive_handover, kernel.channel, 64, timeout=timeout)
            self.assertEqual((expected, left), (got if code == "handover_refused" else code,
                                                [f.blocking for f in kernel.files.values() if f in files]), kinds)
            self.assertTrue(code != "ok" or (b"data", files) == (got[0], [got[1].conn] if got[1] else []))

    def test_the_descriptor_taken_first_is_the_one_sent_and_a_cut_waits_for_it(self):
        def meanwhile():  # other threads close the caller's socket, reuse its number and cut this host
            sock.close()
            kernel.files[number] = "another file"
            racers.append(Racer(lock, kernel.table.cut_host, "h"))
            racers[0].waits()
            return "Pid:\t4242\n" if stage == "fdinfo" else 7
        for stage, step in (("fdinfo", meanwhile), ("script", [meanwhile])):
            kernel, racers, lock = Kernel(self, **{stage: step}), [], WatchedLock(threading.Lock())
            sock = kernel.sock()
            number, kernel.table._host_locks["h"] = sock.fd, lock
            self.assertEqual(("ok", handover.HandoverResult("handed", 1)), kernel.offer(sock)[0])
            self.assertEqual((("ok", 1), True, (), [[sock.conn]], "another file"), (
                racers[0].answer(), sock.conn.cut, kernel.table.handed("h"), kernel.wire, kernel.files.get(number)))


if __name__ == "__main__":
    unittest.main()
