"""The plugin host channel: a message an end sends is written as its frame before anything of the end is kept.

Evidence classes: every test here runs ``host_channel.py`` in this one process, with stand-ins only (a recording
core, plain handler functions): no socket, no host program and no other process.
"""

from __future__ import annotations

import unittest

from recursion_core.plugin_security import host_channel as hc

SURROGATE = "\ud800"
CANNOT = "str (it holds a lone surrogate)"


class Core:
    """A stand-in core: every request its client is handed is kept; the answer is fixed."""

    def __init__(self):
        self.requests = []

    def client_for(self, caller):
        def client(request):
            self.requests.append((caller, request))
            return b'{"ok":true}'
        return client


def ends(side):
    """(the end that sends, its peer) for ``side``."""
    if side == "host":
        return hc.HostEnd({}), hc.DaemonEnd("demo.plugin", Core())
    return hc.DaemonEnd("demo.plugin", Core()), hc.HostEnd({})


def still_sends(end):
    """True when ``end`` still sends its own message: a call at a host, a load at the daemon."""
    if isinstance(end, hc.HostEnd):
        return end.call("registry")["type"] == "call"
    return hc.decode(end.load("demo.plugin", b"{}", {"plugin.py": b"x"})[4:], sender="daemon")["type"] == "load"


class ByeThatCannotBeWrittenTests(unittest.TestCase):
    """A bye whose reason cannot be written: refused naming ``reason``, the channel not ended; a good bye then
    ends it and the peer receives it."""

    def test_each_side(self):
        for side in ("host", "daemon"):
            with self.subTest(side=side):
                end, peer = ends(side)
                with self.assertRaises(ValueError) as caught:
                    end.bye(SURROGATE)
                self.assertIn(f"bye: reason: {CANNOT}", str(caught.exception))
                self.assertIn("nothing was sent", str(caught.exception))
                self.assertTrue(still_sends(end))  # the channel is not ended: the next call still works
                frame = end.bye("done")
                self.assertEqual(hc.decode(frame[4:]), {"type": "bye", "reason": "done"})
                self.assertIsNone(peer.receive(hc.decode(frame[4:])))  # the peer received the bye
                answer = peer.receive({"type": "call", "id": 3, "name": "registry", "args": {}})
                self.assertEqual((answer["type"], answer["code"]), ("refusal", "message_invalid"))  # peer ended
                with self.assertRaises(ValueError):
                    end.bye("again")  # this end ended with the good bye

    def test_a_bye_on_an_ended_channel_still_says_it_ended(self):
        end, _ = ends("host")
        end.bye("done")
        with self.assertRaises(ValueError) as caught:
            end.bye(SURROGATE)
        self.assertEqual(str(caught.exception), hc._ENDED_SEND)


class CallThatCannotBeWrittenTests(unittest.TestCase):
    """A call whose name or args cannot be written: refused naming the field, no id used, no call kept open."""

    ROWS = (
        ("args holds a lone surrogate", "operator", {"command": SURROGATE}, f"call: args: {CANNOT}"),
        ("a key of args holds a lone surrogate", "operator", {SURROGATE: "x"}, f"call: args: {CANNOT}"),
        ("name holds a lone surrogate", SURROGATE, {}, f"call: name: {CANNOT}"),
        ("args holds a set", "operator", {"command": {1}}, "call: args: set"),
        ("args holds NaN", "operator", {"command": float("nan")}, "call: args: float (NaN or infinity)"),
        ("the frame is too large", "operator", {"command": "x" * hc.MAX_FRAME_BYTES},
         "call: the message is larger than a frame holds"),
    )

    def test_every_row(self):
        for label, name, args, said in self.ROWS:
            with self.subTest(row=label):
                host = hc.HostEnd({})
                with self.assertRaises(ValueError) as caught:
                    host.call(name, args)
                self.assertIn(said, str(caught.exception))
                self.assertEqual(host._open, set())  # no call kept open
                sent = host.call("registry")  # the next call still works, with the first id
                self.assertEqual(sent["id"], 0)
                self.assertEqual(hc.decode(hc.encode(sent)[4:]), sent)
                self.assertIsNone(host.receive({"type": "result", "id": 0, "value": []}))
                self.assertEqual(host.answers, {0: {"type": "result", "id": 0, "value": []}})

    def test_what_is_returned_is_the_plain_copy_that_was_written(self):
        class Text(str):
            pass

        host = hc.HostEnd({})
        sent = host.call(Text("operator"), {"command": ("a", Text("b"))})
        self.assertEqual(sent, {"type": "call", "id": 0, "name": "operator", "args": {"command": ["a", "b"]}})
        self.assertIs(type(sent["name"]), str)
        self.assertEqual(hc.decode(hc.encode(sent)[4:]), sent)

    def test_a_call_on_an_ended_channel_still_says_it_ended(self):
        host = hc.HostEnd({})
        host.bye("done")
        with self.assertRaises(ValueError) as caught:
            host.call("operator", {"command": SURROGATE})
        self.assertEqual(str(caught.exception), hc._ENDED_SEND)


class LoadAndAnswersTests(unittest.TestCase):
    """The other messages an end sends: a load (it keeps nothing) and the answers ``receive`` returns."""

    def test_a_load_with_a_path_that_cannot_be_written(self):
        daemon = hc.DaemonEnd("demo.plugin", Core())
        with self.assertRaises(hc.ChannelRefusal) as caught:
            daemon.load("demo.plugin", b"{}", {SURROGATE: b"x"})
        self.assertEqual((caught.exception.code, caught.exception.detail), ("message_invalid", "load: files"))
        self.assertTrue(still_sends(daemon))
        self.assertIsInstance(daemon.bye("done"), bytes)

    def test_an_answer_to_a_call_whose_value_cannot_be_written(self):
        host = hc.HostEnd({"registry": lambda: SURROGATE})
        answer = host.receive({"type": "call", "id": 5, "name": "registry", "args": {}})
        self.assertEqual((answer["type"], answer["code"]), ("refusal", "call_failed"))
        self.assertIn(CANNOT, answer["detail"])
        self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)  # the answer itself is written
        self.assertTrue(still_sends(host))


if __name__ == "__main__":
    unittest.main()
