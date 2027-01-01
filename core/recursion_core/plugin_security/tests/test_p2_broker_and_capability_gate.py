"""The out-of-process plugin broker and the checks before an install: grants, upgrades, sensitive uses, the wall.

The host side is the real host program (``plugin_host._Program``) on a thread, over two in-memory streams, with a wall
record each test chooses: the same program a child process runs, on every system.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.plugin_host import _Program, broker_session, wall_linux
from recursion_core.plugin_host._channel import _Channel
from recursion_core.plugin_host.broker_session import (
    BrokeredCallResult, BrokerPolicy, OutOfProcessPluginBroker, monotonic_grant_intersection,
)
from recursion_core.plugin_security import capability_diff, host_hooks
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.approval import ApprovalGate
from recursion_core.plugin_security.canonical import canonical, parse
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.install import InstallRefused
from recursion_core.plugin_security.manifest import ReservedEffects
from recursion_core.plugin_security.runtime import GilProbe

CORE = Path(__file__).resolve().parents[3]
PLUGIN = "demo.plugin"
USES = ("network", "credential", "process", "order")
PUBLIC, OTHER_PUBLIC = "93.184.216.34", "1.1.1.1"
SOURCE = b"""
import json
core = None
def bind_core(client):
    global core
    core = client
def operator(command):
    if "loop" in command:
        while True:
            core(b"{}")
    form = {} if "loose" in command else {"sort_keys": True, "separators": (",", ":")}
    return json.loads(core(json.dumps(command["core"], **form).encode())) if "core" in command else command
"""
PROVEN = {
    **dict.fromkeys(wall_linux.RECORD_CHECKS, True), "proven": True, "landlock_abi": 6,
    "landlock_scopes": list(wall_linux.EXPECTED_SCOPES_ABI6),
    "writes": {kind: wall_linux.expected_write_outcome(kind, 6) for kind in wall_linux.WRITE_KINDS},
}


class Stream:
    """One direction of the channel: bytes in memory, an end, and a deadline for the daemon's side."""

    def __init__(self):
        self.data, self.ended, self.ready = bytearray(), False, threading.Condition()

    def write(self, data):
        with self.ready:
            if self.ended:
                raise BrokenPipeError
            self.data += data
            self.ready.notify_all()
        return len(data)

    def flush(self):
        pass

    def read(self, size, deadline=None):
        with self.ready:
            left = None if deadline is None else max(0, deadline - time.monotonic())
            if not self.ready.wait_for(lambda: self.data or self.ended, left):
                raise TimeoutError
            taken = bytes(self.data[:size])
            del self.data[:size]
            return taken

    def end(self):
        with self.ready:
            self.ended = True
            self.ready.notify_all()


class HostOnAThread:
    """A transport whose far end is the real host program with the given wall record."""

    def __init__(self, wall):
        self.inward, self.outward, self.pidfd = Stream(), Stream(), None
        self.released, self.wall = 0, wall
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            _Program(_Channel(self.inward, self.outward), GilProbe(), (self.wall, "")).serve()
        except (OSError, EOFError):
            pass
        finally:
            self.outward.end()

    def write(self, data, deadline):
        self.inward.write(data)

    def read(self, size, deadline):
        return self.outward.read(size, deadline)

    def terminate(self, grace_s):
        self.thread.join(grace_s)
        self.inward.end()
        self.outward.end()

    def pin_pidfd(self):
        return self.pidfd

    def release(self):
        self.released += 1
        self.thread.join(10)


class RecordingCore:
    """Stands in for the core service: keeps what reached it and answers ok."""

    def __init__(self):
        self.seen = []

    def client_for(self, caller):
        def call(request):
            self.seen.append((caller, parse(request)))
            return canonical({"ok": True})
        return call


class BrokerCase(unittest.TestCase):
    def broker(self, *, wall=PROVEN, answer=None, policy=None, **options):
        """A broker over ``HostOnAThread``; ``answer`` is the person's, None when they never decide."""
        self.transports, self.drawn = [], []

        def factory(core_folder):
            self.transports.append(HostOnAThread(wall))
            return self.transports[-1]

        def wait(approval_id, digest):
            if answer is not None:
                gate.decide(approval_id, digest, "person", answer)

        gate = ApprovalGate(lambda *shown: self.drawn.append(shown),
                            lambda credential: "operator_ui" if credential == "person" else None, lambda: 1000)
        options = {"gate": gate, "wait": wait, "reserved": ReservedEffects(), "transport_factory": factory, **options}
        policy = policy or BrokerPolicy(worker_ceiling=USES, gil_check="off",
                                        effect_permissions={"order": "order", "net": "network"})
        made = OutOfProcessPluginBroker(policy, **options)
        self.addCleanup(made.stop)
        return made

    @staticmethod
    def open(broker, *, perms=USES, **over):
        given = {"manifest_perms": perms, "install_grant": perms, "origin": "model",
                 "network_destinations": ("api.example.com", "meta.example.com:8080"),
                 "credential_refs": ("demo/key", "venue/key"), **over}
        return broker.open_session(PLUGIN, **given)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception)
        return caught.exception


class GrantTests(BrokerCase):
    def test_a_grant_is_never_more_than_any_layer(self):
        layers = (("order", "read", "network"), ["network", "read", "panel"], {"read", "network", "credential"})
        for ceiling, manifest, grant in ((a, b, c) for a in layers for b in layers for c in layers):
            held = monotonic_grant_intersection(ceiling, manifest, grant)
            self.assertEqual(set(held), set(ceiling) & set(manifest) & set(grant))
        self.assertEqual(monotonic_grant_intersection(*layers), ("read", "network"))
        for missing in range(3):
            some = [("read", "order")] * 3
            some[missing] = ("read",)
            self.assertEqual(monotonic_grant_intersection(*some), ("read",))
        self.assertEqual(BrokerPolicy().worker_ceiling, ())
        given = {"order": "order"}
        policy = BrokerPolicy(effect_permissions=given)
        given["net"] = "network"
        with self.assertRaises(TypeError):
            policy.effect_permissions["net"] = "network"
        self.assertEqual((policy.effect_permissions, policy.allow_private_addresses), ({"order": "order"}, False))
        self.assertNotIn("allow_private_addresses", repr(policy))
        for at in range(3):
            for ring in ("S0", "s0", "ring:S0"):
                some = [("read",)] * 3
                some[at] = ("read", ring)
                self.refused("INVALID_HOST_RING", monotonic_grant_intersection, *some)
            for bad in ("read", {"read": False}, ("read ",), (1,), None):
                some = [("read",)] * 3
                some[at] = bad
                self.refused("grant_invalid", monotonic_grant_intersection, *some)

    def test_the_session_grant_holds_at_the_core_and_on_the_channel(self):
        core = RecordingCore()
        session = self.open(self.broker(core=core), perms=("network",))
        early = session.call("operator", {"command": {}})
        self.assertEqual((early.ok, early.code), (False, "call_not_offered"))
        loaded = session.load(b"{}", {"plugin.py": SOURCE})
        self.assertEqual(loaded.value, {"offers": ["operator"], "bind_core": "bound"})
        self.assertEqual(session.call("operator", {"command": {"a": 1}}), BrokeredCallResult(True, {"a": 1}))

        def ask(op, kind):
            request = {"protocol": "csl-core/v0", "op": op, "args": {"effect": {"kind": kind}}}
            return session.call("operator", {"command": {"core": request}}).value

        for op in ("effect.request", "effect.authorize"):
            self.assertEqual(ask(op, "order.place")["refusal"], {"code": "permission_required"})
            self.assertEqual(ask(op, "unknown.kind")["refusal"], {"code": "effect_kind_unmapped"})
            self.assertEqual(ask(op, None)["refusal"], {"code": "effect_kind_unmapped"})
        loose = session.call("operator", {"command": {"loose": 1, "core": {"op": "effect.request", "args": {}}}})
        self.assertEqual(loose.value["refusal"], {"code": "noncanonical_value"})
        self.assertEqual(core.seen, [])
        self.assertEqual(ask("effect.request", "net.get"), {"ok": True})
        self.assertEqual([caller for caller, _ in core.seen], [PLUGIN])
        for name, code in (("net.other", "call_unknown"), ("net.connect", "call_reserved"),
                           ("surfaces", "call_not_offered")):
            self.assertEqual(session.call(name).code, code)
        large = session.load(b"x" * (hc.MAX_MANIFEST_BYTES + 1), {"plugin.py": SOURCE})
        self.assertEqual((large.code, session.closed), ("load_too_large", False))

    def test_a_host_that_forges_or_never_answers_gets_nothing(self):
        core = RecordingCore()
        policy = BrokerPolicy(worker_ceiling=USES, gil_check="off", call_timeout_s=0.5)
        session = self.open(self.broker(core=core, policy=policy))
        self.assertTrue(session.load(b"{}", {"plugin.py": SOURCE}).ok)
        forged = {"type": "core", "id": 1, "bytes_b64": base64.b64encode(b"{}").decode(), "plugin_id": "other.plugin"}
        self.transports[0].outward.write(hc.encode(forged))
        self.transports[0].outward.write(hc.encode({"type": "result", "id": 999, "value": "not asked for"}))
        self.assertEqual(session.call("operator", {"command": {"a": 2}}).value, {"a": 2})
        self.assertEqual(core.seen, [])
        began = time.monotonic()
        self.assertEqual(session.call("operator", {"command": {"loop": 1}}).code, "host_timeout")
        self.assertLess(time.monotonic() - began, 10)
        self.assertTrue(session.closed)
        self.refused("session_closed", session.call, "operator", {"command": {}})


class UpgradeTests(unittest.TestCase):
    @staticmethod
    def record(release, **axes):
        caps = {axis: [] for axis in capability_diff.AXES} | {"budgets": dict.fromkeys(capability_diff.BUDGET_KEYS, 0)}
        return {"schema": capability_diff.SCHEMA, "plugin_id": PLUGIN, "release_seq": release,
                "issued_at": f"2026-12-{release:02}T00:00:00Z", "capabilities": caps | axes}

    def test_an_upgrade_that_wants_more_waits_and_a_bad_one_is_refused(self):
        installed = self.record(2, network=["api.example.com:443"], surface_rings=["S1"])
        wider = host_hooks.evaluate_upgrade_diff(
            installed, self.record(3, network=["*.example.com:443"], surface_rings=["S1"]))
        self.assertEqual((wider.decision.value, wider.requires_consent, wider.auto_upgrade),
                         ("CAPABILITY_EXPANDED", True, False))
        self.assertEqual(len(wider.consent_items), 1)
        for axes, decision in (({"network": ["api.example.com:443"], "surface_rings": ["S1"]}, "CAPABILITY_UNCHANGED"),
                               ({"surface_rings": ["S1"]}, "CAPABILITY_NARROWED")):
            diff = host_hooks.evaluate_upgrade_diff(installed, self.record(3, **axes))
            self.assertEqual((diff.decision.value, diff.auto_upgrade), (decision, True))
        for candidate, reason in ((self.record(1), "DOWNGRADE"), (self.record(2), "DOWNGRADE"),
                                  (self.record(3, surface_rings=["S0"]), "INVALID_HOST_RING"),
                                  ({}, "MALFORMED_RECORD")):
            diff = host_hooks.evaluate_upgrade_diff(installed, candidate)
            self.assertEqual((diff.decision.value, diff.reason), ("CAPABILITY_REJECTED", reason))
            self.assertFalse(diff.auto_upgrade or diff.requires_consent)


class SensitiveUseTests(BrokerCase):
    RUN = {"run_id": "run-1", "connection": "conn-1"}

    def test_a_network_use_needs_the_grant_a_public_address_and_the_person(self):
        broker = self.broker(answer=True)
        session = self.open(broker)
        for address in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "::1", "::ffff:192.168.1.1", "fd00:ec2::254"):
            self.refused("address_refused", broker.admit_network_use, session, "api.example.com", [address], **self.RUN)
        for name in ("evil.example.com", "api.example.com:8443", "10.0.0.5"):
            self.refused("destination_not_granted", broker.admit_network_use, session, name, [PUBLIC], **self.RUN)
        self.assertEqual(self.drawn, [])  # a refused destination never asks the person
        for _ in range(2):
            self.assertEqual(
                broker.admit_network_use(session, "api.example.com", ["10.0.0.5", PUBLIC], **self.RUN), PUBLIC)
        self.assertEqual(len(self.drawn), 1)  # the first use asks, the next goes
        session.close()
        self.refused("session_closed", broker.admit_network_use, session, "api.example.com", [PUBLIC], **self.RUN)

    def test_a_model_written_plugin_asks_on_each_use_and_a_refusal_holds(self):
        broker = self.broker(answer=True, reserved=ReservedEffects(frozenset(), ("venue/",)))
        session = self.open(broker)
        for count in (1, 2):
            broker.admit_sensitive_handle(session, "credential", "demo/key", run_id=f"run-{count}", connection="c")
            self.assertEqual(len(self.drawn), count)
        for ref, code in (("venue/key", "credential_reserved"), ("x/key", "credential_not_granted")):
            self.refused(code, broker.admit_sensitive_handle, session, "credential", ref, **self.RUN)
        with self.assertRaises(ValueError):
            broker.admit_sensitive_handle(session, "network", "api.example.com", **self.RUN)
        for answer in (False, None):  # vetoed, and never answered
            broker = self.broker(answer=answer)
            session = self.open(broker)
            self.refused("approval_not_granted", broker.admit_sensitive_handle, session, "process", "git", **self.RUN)
            self.refused("approval_not_granted", broker.admit_network_use, session, "api.example.com", [PUBLIC],
                         **self.RUN)
            self.assertEqual(session._admitted, set())
        for options, code in (({"gate": None}, "approval_required"),
                              ({"reserved": None}, "reserved_effects_unconfigured")):
            broker = self.broker(answer=True, **options)
            session = self.open(broker)
            self.refused(code, broker.admit_network_use, session, "api.example.com", [PUBLIC], **self.RUN)
        session = self.open(broker := self.broker(answer=True), perms=("read",))
        self.refused("permission_required", broker.admit_network_use, session, "api.example.com", [PUBLIC], **self.RUN)

    def test_a_plugin_in_several_registries_is_never_guessed(self):
        names = ("alpha", "beta")
        listed = [{"name": name, "kind": "local", "address": f"/srv/{name}", "commit": None} for name in names]
        store = mock.Mock(read=lambda: json.dumps({"shape": 1, "registries": listed}).encode())

        def resolve(probe):
            return host_hooks.resolve_registry_plugin(store, PLUGIN, probe)

        self.assertEqual(resolve(lambda registry: registry.name == "beta").name, "beta")
        for probe, code in ((lambda registry: registry.name in names, "plugin_in_several_registries"),
                            (lambda registry: False, "plugin_not_in_any_registry"),
                            (lambda registry: "maybe", "plugin_not_in_any_registry")):
            with self.assertRaises(InstallRefused) as caught:
                resolve(probe)
            self.assertEqual(caught.exception.code, code)


class WallAndStopTests(BrokerCase):
    def test_no_host_goes_on_without_a_proven_wall(self):
        record = dict(PROVEN)
        weaker = [None, {}, record | {"proven": False}, record | {"new_socket": False},
                  record | {"landlock_scopes": []},
                  record | {"writes": PROVEN["writes"] | {"create_file": "let_through"}}]
        for wall in weaker:
            broker = self.broker(wall=wall)
            with self.subTest(wall=wall), mock.patch.object(broker_session, "_START_REFUSAL_S", 0.01):
                self.refused("plugin_wall_unproven", self.open, broker)
                self.assertEqual((broker._sessions, self.transports[0].released), ({}, 1))
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(subprocess, "Popen") as started:
            self.refused("platform_unsupported", self.open, self.broker(transport_factory=None))
            started.assert_not_called()

    def test_stop_ends_every_host_and_cuts_its_sockets_once(self):
        service = host_hooks.PluginBrokerService()
        early = self.refused("unavailable", lambda: service.broker)
        self.assertEqual(early.detail, "plugin_broker_stopped")
        service.start(None)
        made = self.broker()
        service.configure(policy=made.policy, transport_factory=made._factory)
        broker = service.broker
        self.assertIs(service.broker, broker)
        session = self.open(broker)
        self.assertTrue(session.load(b"{}", {"plugin.py": SOURCE}).ok)
        ours, theirs = socket.socketpair()
        self.addCleanup(theirs.close)
        theirs.settimeout(10)
        broker.handovers._hosts[PLUGIN] = {1: ours.detach()}
        with mock.patch.object(broker.handovers, "cut_host", wraps=broker.handovers.cut_host) as cut:
            service.stop(None)
            self.assertEqual(theirs.recv(1), b"")
            self.assertFalse(self.transports[0].thread.is_alive())
            service.stop(None)
            broker.stop()
            session.close()
        cut.assert_called_once_with(PLUGIN)
        self.assertEqual((service.ready, self.transports[0].released, broker._sessions), (False, 1, {}))
        for call in (lambda: self.open(broker), lambda: service.broker):
            self.assertEqual(self.refused("unavailable", call).detail, "plugin_broker_stopped")

    def test_only_a_socket_to_an_admitted_address_is_handed_over(self):
        broker = self.broker(answer=True)
        session = self.open(broker)
        broker.admit_network_use(session, "meta.example.com:8080", [PUBLIC], run_id="run-1", connection="c")
        channel = socket.socket()
        self.addCleanup(channel.close)
        for peer, code in (((OTHER_PUBLIC, 8080), "destination_not_granted"),
                           ((PUBLIC, 443), "destination_not_granted"), ("", "destination_not_granted"),
                           ((PUBLIC, 8080), "platform_unsupported"),
                           (("::ffff:" + PUBLIC, 8080, 0, 0), "platform_unsupported")):
            sock = socket.socket()
            with self.subTest(peer=peer), mock.patch.object(socket.socket, "getpeername", lambda _, peer=peer: peer):
                self.refused(code, broker.handover_socket, session, channel, sock, b"x")
                self.assertEqual(sock.fileno(), -1)

    def test_a_close_during_a_hand_over_never_frees_the_descriptor_it_uses(self):
        channel, used = socket.socket(), []
        self.addCleanup(channel.close)

        def opened():
            broker = self.broker(answer=True)
            session = self.open(broker)
            broker.admit_network_use(session, "meta.example.com:8080", [PUBLIC], run_id="run-1", connection="c")
            pipes = broker_session._PipeTransport.__new__(broker_session._PipeTransport)
            pipes._pidfd_lock, pipes._process, pipes._folder = threading.Lock(), None, tempfile.mkdtemp()
            pipes.pidfd, other = os.pipe()  # any descriptor does: what is tested is who closes it, and when
            self.addCleanup(os.close, other)
            self.addCleanup(pipes.release)
            self.transports[0].pin_pidfd = pipes.pin_pidfd
            return broker, session, pipes

        def hand(channel):
            with mock.patch.object(socket.socket, "getpeername", lambda _: (PUBLIC, 8080)):
                return broker.handover_socket(session, channel, sock, b"x")

        def hand_over(*_, host_pidfd):
            own = pipes.pidfd
            pipes.release()  # the close on another thread gets this far while the hand-over runs
            self.assertRaises(OSError, os.fstat, own)
            os.fstat(host_pidfd)
            used.append(host_pidfd)
            if fails:
                raise ValueError("before it took the socket")
            return broker_session.handover.HandoverResult("host_slow")

        for fails in (False, True):
            broker, session, pipes = opened()
            sock = socket.socket()
            self.addCleanup(sock.close)
            with self.subTest(fails=fails), mock.patch.object(broker.handovers, "hand_over", hand_over):
                if fails:
                    self.assertRaises(ValueError, hand, channel)
                else:
                    self.assertEqual(hand(channel).outcome, "host_slow")
                self.assertRaises(OSError, os.fstat, used[-1])
                self.assertEqual(sock.fileno() == -1, fails)  # a slow host leaves it the caller's
                self.assertIsNone(pipes.pin_pidfd())
        self.assertEqual(len(used), 2)

        broker, session, pipes = opened()

        def closing():
            used.append(pipes.pin_pidfd())
            session.closed = True
            return used[-1]

        sock = socket.socket()
        self.assertRaises(TypeError, hand, None)
        self.assertEqual(sock.fileno(), -1)
        with mock.patch.object(broker.handovers, "hand_over") as never:
            self.transports[0].pin_pidfd, sock = closing, socket.socket()
            self.refused("session_closed", hand, channel)
            self.assertRaises(OSError, os.fstat, used[-1])
            self.assertEqual(sock.fileno(), -1)
            never.assert_not_called()


class CompositionTests(unittest.TestCase):
    def test_compose_registers_the_broker_and_starts_nothing(self):
        code = (
            "import json, sys\n"
            "from recursion_core.control import hooks\n"
            "composed = hooks.compose()\n"
            "from recursion_core.plugin_security import host_hooks\n"
            "service = host_hooks.broker_of(composed)\n"
            "named = [s.name for s in composed._services].count('plugin_broker')\n"
            "before = service.ready\n"
            "service.start(None)\n"
            "ready = service.ready\n"
            "service.stop(None)\n"
            "heavy = [m for m in sys.modules if m.startswith('recursion_core.plugin_host')]\n"
            "service.start(None)\n"
            "granted = service.broker.policy.worker_ceiling\n"
            "service.stop(None)\n"
            "print(json.dumps([named, before, ready, heavy, list(granted), composed.start_on,\n"
            "                  'cryptography' in sys.modules]))\n")
        flags = ["-X", "gil=0"] if sysconfig.get_config_var("Py_GIL_DISABLED") else []
        done = subprocess.run([sys.executable, "-B", "-X", "utf8", *flags, "-c", code], capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(CORE)}, timeout=120, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), [1, False, True, [], [], False, False])


if __name__ == "__main__":
    unittest.main()
