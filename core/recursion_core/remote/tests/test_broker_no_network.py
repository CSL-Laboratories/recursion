"""The broker and the hand frames open no socket and fetch no URL (lane REMOTE, wave 3).

An audit hook (``sys.addaudithook``) records every ``socket.*`` and ``urllib.*`` event. A fresh child
interpreter installs it before it imports ``broker`` and ``hand_frames``, so the import itself is watched,
then exercises both; this process installs one too and exercises both again. Each hook is first shown to
see an event of each family (``sys.audit`` of a probe name), so an empty record means none happened.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
from pathlib import Path

CORE = str(Path(__file__).resolve().parents[3])
WATCHDOG_S = 120.0
FAMILIES = ("socket.", "urllib.")

_events: list = []
_watching = threading.Event()
_installed = []


def _hook(event: str, args) -> None:
    if _watching.is_set() and event.startswith(FAMILIES):
        _events.append(event)


def exercise() -> int:
    """Every public path of both modules, once; returns how many steps ran."""
    from recursion_core.remote import hand_frames
    from recursion_core.remote.broker import GENESIS_HASH, BrokerRefused, CapabilityBroker, head_hash

    steps = 0
    frame = hand_frames.encode_snapshot(1, 0, b"result")
    steps += hand_frames.decode_snapshot(frame, epoch=1).body == b"result"
    raw = hand_frames.encode_control({"v": 1, "kind": "ack", "job": "job-1", "seq": 0, "status": "recorded"})
    steps += hand_frames.decode_control(raw)["kind"] == "ack"
    broker = CapabilityBroker(("read", "run.stop", "run"), key=bytes(32))
    grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)
    call = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0}
    steps += broker.check(grant.as_dict(), call)["ok"]
    steps += broker.ack("job-1", 0, frame, grant=grant)["status"] == "recorded"
    head = broker.sign_revocation_head(1, GENESIS_HASH, ["hand-9"])
    steps += broker.apply_revocation_head(head) == 1
    steps += len(head_hash(head)) == 64
    steps += broker.stop() == 1
    steps += broker.ack("job-1", 1, hand_frames.encode_snapshot(1, 1, b"x"), grant=grant)["status"] == "discarded"
    steps += broker.resume(2) == 2
    try:
        broker.issue_grant("hand-1", "sid-1", "job-2", "host.exec", 1)
    except BrokerRefused as exc:
        steps += exc.code == "reserved_capability"
    return steps


STEPS = 10

CHILD = r"""
import json, sys
core = sys.argv[1]
events = []
def hook(event, args):
    if event.startswith(("socket.", "urllib.")):
        events.append(event)
sys.addaudithook(hook)
sys.audit("socket.__probe__")
sys.audit("urllib.__probe__")
probes, events[:] = list(events), []
sys.path.insert(0, core)
import recursion_core.remote.hand_frames
import recursion_core.remote.broker
imported = list(events)
from recursion_core.remote.tests.test_broker_no_network import exercise
steps = exercise()
gil = sys._is_gil_enabled() if hasattr(sys, "_is_gil_enabled") else True
sys.stderr.write(json.dumps({"probes": probes, "imported": imported, "events": events, "steps": steps,
                             "gil": gil}) + "\n")
"""


class NoNetworkTests(unittest.TestCase):
    def test_broker_no_network_in_a_fresh_interpreter(self) -> None:
        import subprocess

        argv = [sys.executable, "-I", "-B", "-W", "error::ResourceWarning"]
        if sys._xoptions.get("gil") == "0":
            argv += ["-X", "gil=0"]
        env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        done = subprocess.run(argv + ["-c", CHILD, CORE], capture_output=True, text=True, timeout=WATCHDOG_S,
                              env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, "")
        report = json.loads(done.stderr.strip().splitlines()[-1])
        self.assertEqual(report["probes"], ["socket.__probe__", "urllib.__probe__"])
        self.assertEqual(report["imported"], [])
        self.assertEqual(report["events"], [])
        self.assertEqual(report["steps"], STEPS)
        if sys._xoptions.get("gil") == "0":
            self.assertIs(report["gil"], False)

    def test_broker_no_network_in_this_interpreter(self) -> None:
        if not _installed:
            sys.addaudithook(_hook)
            _installed.append(True)
        _events.clear()
        _watching.set()
        try:
            sys.audit("socket.__probe__")
            sys.audit("urllib.__probe__")
            probes = list(_events)
            _events.clear()
            steps = exercise()
            seen = list(_events)
        finally:
            _watching.clear()
        self.assertEqual(probes, ["socket.__probe__", "urllib.__probe__"])
        self.assertEqual(steps, STEPS)
        self.assertEqual(seen, [])


if __name__ == "__main__":
    unittest.main()
