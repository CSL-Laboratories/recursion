"""A load that carries an id is answered (host.v1.json draft 11); a load without one is answered as at draft 10.

The host children reuse the harness of test_host_program (its stand-in wall, its environment and its frame reader)
without running its tests: the harness is borrowed through the module, never imported by name.
"""
from __future__ import annotations

import itertools
import json
import re
import unittest

from recursion_core.plugin_host import _NOT_COMPILED
from recursion_core.plugin_host.tests import test_host_program as hp
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.limits import ARTIFACT, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES

TWO = b"def operator(command):\n    return command\n\ndef registry():\n    return {'panels': []}\n"
RAISES = b"def bind_core(client):\n    raise LookupError('x')\n\ndef operator(command):\n    return 'still here'\n"
BINDS = b"KEPT = []\n\ndef bind_core(client):\n    KEPT.append(client)\n"


def load_with_id(id_, source=hp.SOURCE):
    return dict(hp.load(source), id=id_)


@hp.skip_host_children
class LoadAnswerTests(unittest.TestCase):
    counter = itertools.count()
    setUpClass = hp.HostProgramTests.__dict__["setUpClass"]
    exchange = hp.HostProgramTests.exchange
    assert_refusal = hp.HostProgramTests.assert_refusal

    def test_a_load_with_an_id_is_answered_with_its_offers(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5, TWO), hp.call(7, command={"a": 1}), hp.BYE)
        self.assertEqual(replies, [hp.result(5, {"offers": ["operator", "registry"], "bind_core": "absent"}),
                                   hp.result(7, {"a": 1})])

    def test_a_load_without_an_id_is_answered_as_at_draft_10(self):
        replies, _, _, _ = self.exchange(hp.HELLO, hp.load(TWO), hp.call(7, command={"a": 1}), hp.BYE)
        self.assertEqual(replies, [hp.result(7, {"a": 1})])

    def test_a_bind_core_that_binds_is_said_bound(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5, BINDS), hp.BYE)
        self.assertEqual(replies, [hp.result(5, {"offers": [], "bind_core": "bound"})])

    def test_a_bind_core_that_raises_keeps_the_module_under_an_id(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5, RAISES), hp.call(7, command={}), hp.BYE)
        self.assertEqual(replies, [hp.result(5, {"offers": ["operator"], "bind_core": "failed:LookupError"}),
                                   hp.result(7, "still here")])

    def test_a_load_after_a_bind_core_that_raised_is_not_taken_again(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5, RAISES), load_with_id(6, RAISES), hp.BYE)
        self.assertEqual(replies[0], hp.result(5, {"offers": ["operator"], "bind_core": "failed:LookupError"}))
        self.assert_refusal(replies[1], 6, "message_invalid")

    def test_a_second_load_is_refused_with_its_own_id(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5), load_with_id(6), hp.BYE)
        self.assertEqual(replies[0]["type"], "result")
        self.assert_refusal(replies[1], 6, "message_invalid")

    def test_an_artifact_that_does_not_compile_is_refused_with_the_loads_id(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5, b"def ("), hp.BYE)
        self.assert_refusal(replies[0], 5, "message_invalid", _NOT_COMPILED)

    def test_an_unproven_wall_refuses_the_load_with_its_id(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5), hp.BYE, wall="nolandlock")
        self.assert_refusal(replies[0], 5, "plugin_wall_unproven")

    def test_the_gil_found_on_after_the_load_is_refused_with_its_id(self):
        replies, _, _, _ = self.exchange(hp.HELLO, load_with_id(5), hp.BYE, states=(True,))
        self.assert_refusal(replies[0], 5, "host_gil_enabled", hc.GIL_WORK_RAN)


class LoadIdOnTheChannelTests(unittest.TestCase):
    """What the schema cannot decide is held by the code: a fraction, a bool, the wrong side."""

    def test_an_id_that_is_not_a_whole_number_is_refused_at_the_host(self):
        for bad in (1.0, True, -1, hc.MAX_ID + 1, "1"):
            with self.subTest(id=bad):
                with self.assertRaises(hc.ChannelRefusal) as caught:
                    hc.check_message(load_with_id(bad), receiver="host")
                self.assertEqual((caught.exception.code, caught.exception.detail), ("message_invalid", "load: id"))
        self.assertEqual(hc.check_message(load_with_id(hc.MAX_ID), receiver="host")["id"], hc.MAX_ID)

    def test_a_load_is_never_taken_from_the_host_id_or_none(self):
        for message in (load_with_id(1), hp.load()):
            with self.subTest(id="id" in message):
                with self.assertRaises(hc.ChannelRefusal) as caught:
                    hc.check_message(message, receiver="daemon")
                self.assertEqual(caught.exception.code, "message_wrong_side")

    def test_the_daemon_end_builds_the_draft_10_load_without_an_id(self):
        end = hc.DaemonEnd("demo.plugin", None)
        plain = end.load("demo.plugin", b"{}", {ARTIFACT: b"x"})
        self.assertNotIn("id", hc.decode(plain[4:], sender="daemon"))
        with_id = end.load("demo.plugin", b"{}", {ARTIFACT: b"x"}, id_=7)
        self.assertEqual(hc.decode(with_id[4:], sender="daemon")["id"], 7)
        with self.assertRaises(hc.ChannelRefusal):
            end.load("demo.plugin", b"{}", {ARTIFACT: b"x"}, id_=1.0)

    def test_the_largest_package_does_not_fit_with_an_id(self):
        end = hc.DaemonEnd("p" + "a" * 63, None)
        manifest, files = b"m" * MAX_MANIFEST_BYTES, {ARTIFACT: b"x" * MAX_ARTIFACT_BYTES}
        self.assertEqual(len(end.load(end.plugin_id, manifest, files)) - 4, hc.MAX_LOAD_FRAME_BYTES)
        with self.assertRaises(hc.ChannelRefusal) as caught:
            end.load(end.plugin_id, manifest, files, id_=1)
        self.assertEqual(caught.exception.code, "load_too_large")

    def test_a_daemon_with_no_core_refuses_every_core_request(self):
        end = hc.DaemonEnd("demo.plugin", None)
        self.assertIsNone(end.receive({"type": "hello", "channel": hc.CHANNEL}))
        answer = end.receive({"type": "core", "id": 3, "bytes_b64": hp.b64(b"{}")})
        self.assertEqual(answer, {"type": "refusal", "id": 3, "code": "core_unavailable",
                                  "detail": hc.CORE_UNAVAILABLE_DETAIL})


class DraftElevenTests(unittest.TestCase):
    ROOT = hp.CORE.parent / "schemas/plugin/v1"

    def schema(self):
        return json.loads((self.ROOT / "host.v1.json").read_text(encoding="utf-8"))

    def test_every_optional_field_of_the_schema_is_the_codes(self):
        for kind, row in self.schema()["x-message-types"].items():
            with self.subTest(kind=kind):
                code = {sender: sorted(hc.OPTIONAL_MESSAGE_FIELDS.get((kind, sender), frozenset())
                                       | (hc.LOAD_OPTIONAL_FIELDS if kind == "load" and sender == "daemon"
                                          else frozenset()))
                        for sender in hc.SIDES}
                self.assertEqual(row.get("optional_from", {}), {k: v for k, v in code.items() if v})

    def test_core_unavailable_comes_before_load_too_large(self):
        self.assertEqual(hc.REFUSAL_CODES[-2:], ("core_unavailable", "load_too_large"))
        self.assertEqual(tuple(self.schema()["x-refusal-codes"])[-2:], ("core_unavailable", "load_too_large"))

    def test_the_draft_11_heading_carries_an_iso_date(self):
        lines = [line for line in (self.ROOT / "CHANGES.md").read_text(encoding="utf-8").splitlines()
                 if line.startswith("## `host.v1.json` is `1.0-draft.11`")]
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r"\(\d{4}-\d{2}-\d{2}\)$")


if __name__ == "__main__":
    unittest.main()
