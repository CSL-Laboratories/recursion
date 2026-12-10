"""Rex-14: a run record of plain values is copied without ``copy.deepcopy``; canonical text sorts ASCII keys
without a key function; a plain operator profile is copied without JSON text; a connection worker that could not
start is never left for ``close`` to join."""

from __future__ import annotations

import copy
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.control import methods
from recursion_core.control import operator_reads
from recursion_core.control import operator_reads_socket as transport
from recursion_core.control import registry as registry_module
from recursion_core.control.operator_reads import OperatorReads
from recursion_core.control.registry import InMemoryRunRegistry

RECORD = {"run_id": "run-1", "tenant": "t", "engine": "e", "state": "running", "cgroup": None, "started_at": 1.5,
          "stop": None, "start_key": {"client_key": "k", "engine": "e", "prompt_sha256": "a" * 64}, "generation": 1,
          "cgroup_marker": None, "members": [{"member_id": "m1", "pid": 7}], "stop_attestation": None}
CAN_SERVE = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")


def reference_canonical_text(value, depth=0):
    """``methods.canonical_text`` as it was at 3893a668: the oracle the ASCII path is held to."""
    if depth > methods.MAX_DEPTH:
        raise methods.NoCanonicalText("depth")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) in (int, float):
        return methods._number(value)
    if isinstance(value, str):
        return methods._string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(reference_canonical_text(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise methods.NoCanonicalText("key")
        keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(methods._string(key) + ":" + reference_canonical_text(value[key], depth + 1)
                              for key in keys) + "}"
    raise methods.NoCanonicalText("type")


class Backwards(str):
    def __lt__(self, other):
        return str.__gt__(self, other)


class RecordCopyTests(unittest.TestCase):
    def test_a_plain_record_is_copied_without_deepcopy_and_the_copy_is_its_own(self) -> None:
        registry = InMemoryRunRegistry([RECORD])
        with mock.patch.object(registry_module.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            got = registry.get("run-1")
        self.assertEqual(deep.call_count, 0)
        self.assertEqual(got, registry.get("run-1"))
        got["members"].append({"member_id": "m2", "pid": 8})
        got["start_key"]["engine"] = "other"
        self.assertEqual(registry.get("run-1")["members"], [{"member_id": "m1", "pid": 7}])
        self.assertEqual(registry.get("run-1")["start_key"]["engine"], "e")

    def test_a_record_holding_any_other_value_is_still_copied_by_deepcopy(self) -> None:
        registry = InMemoryRunRegistry([dict(RECORD, run_id="run-2", note=(1, [2]))])
        with mock.patch.object(registry_module.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            got = registry.get("run-2")
        self.assertEqual(deep.call_count, 1)
        self.assertEqual(got["note"], (1, [2]))

    def test_a_record_with_a_shared_container_dag_falls_back_to_deepcopy_preserving_identity(self) -> None:
        node: list = [1]
        for _ in range(20):
            node = [node, node]
        shared_dict = {"k": 1}
        rec = dict(RECORD, run_id="run-dag", dag=node, left=shared_dict, right=shared_dict)
        registry = InMemoryRunRegistry([rec])
        with mock.patch.object(registry_module.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            t0 = time.monotonic()
            got = registry.get("run-dag")
            elapsed = time.monotonic() - t0
        self.assertEqual(deep.call_count, 1)
        self.assertLess(elapsed, 0.1)
        cur = got["dag"]
        self.assertIsNot(cur, node)
        for _ in range(20):
            self.assertIs(cur[0], cur[1])
            cur = cur[0]
        self.assertEqual(cur, [1])
        self.assertIs(got["left"], got["right"])
        self.assertIsNot(got["left"], shared_dict)


class CanonicalTextTests(unittest.TestCase):
    def test_ascii_keys_are_sorted_without_a_key_function(self) -> None:
        with mock.patch.object(methods, "sorted", create=True, wraps=sorted) as calls:
            text = methods.canonical_text({"b": 1, "a": {"d": 2, "c": [3]}})
        self.assertEqual(text, '{"a":{"c":[3],"d":2},"b":1}')
        self.assertGreaterEqual(calls.call_count, 2)
        self.assertTrue(all("key" not in call.kwargs for call in calls.call_args_list))

    def test_every_key_mix_gives_the_text_it_gave_before(self) -> None:
        keys = ["a", "B", "_", "aa", "a\x00", "\x7f", "", "\u00e9", "\uffff", "\ue000", "\U0001F600", "z1"]
        values = [{k: i for i, k in enumerate(keys)}, {k: [k] for k in keys[:7]}, {k: {k: None} for k in keys[5:]},
                  {Backwards("a"): 1, Backwards("b"): 2}, {"x": 1, Backwards("y"): 2}]
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(methods.canonical_text(value), reference_canonical_text(value))


class ProfileCopyTests(unittest.TestCase):
    PROFILE = {"profile_id": "p-1", "limits": {"rows": 50, "ratio": 0.5}, "flags": ["a", None, True]}

    def test_a_plain_profile_is_copied_without_json_text(self) -> None:
        reads = OperatorReads({}, profile=self.PROFILE)
        with mock.patch.object(operator_reads.json, "dumps", wraps=json.dumps) as dumps:
            profile = reads.profile
            refused = operator_reads.refusal(operator_reads.REPLY_TOO_LARGE, profile=profile)
        self.assertEqual(dumps.call_count, 0)
        self.assertEqual(profile, self.PROFILE)
        self.assertEqual(refused["profile"], self.PROFILE)
        profile["limits"]["rows"] = 1
        self.assertEqual(reads.profile["limits"]["rows"], 50)

    def test_any_other_profile_still_goes_through_json(self) -> None:
        refused = operator_reads.refusal(operator_reads.REPLY_TOO_LARGE, profile={"t": (1, 2), 3: "x"})
        self.assertEqual(refused["profile"], {"t": [1, 2], "3": "x"})


@unittest.skipUnless(CAN_SERVE, "the owner-only server needs AF_UNIX, SO_PEERCRED and os.getuid (Linux)")
class UnstartedWorkerTests(unittest.TestCase):
    def test_a_worker_that_could_not_start_never_stops_close(self) -> None:
        base = tempfile.mkdtemp(prefix="rex14-")
        self.addCleanup(shutil.rmtree, base, True)
        path = os.path.join(base, "recursion", "operator-reads.sock")
        server = transport.OperatorReadsServer(OperatorReads({}, profile={"profile_id": "p-1"}), path).start()
        real = threading.Thread

        class CannotStart(real):
            def start(self):
                if self.name == "operator-reads-conn":
                    raise RuntimeError("can't start new thread")
                super().start()

        with mock.patch.object(transport.threading, "Thread", CannotStart):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(5)
                conn.connect(path)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
        self.assertEqual(json.loads(buf.partition(b"\n")[0])["code"], transport.BUSY)
        server.close()  # raised RuntimeError (cannot join thread before it is started) before the socket went
        self.assertFalse(os.path.lexists(path))


if __name__ == "__main__":
    unittest.main()
