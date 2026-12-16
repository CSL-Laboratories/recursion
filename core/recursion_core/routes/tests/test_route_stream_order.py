import json
import unittest
from unittest.mock import Mock

from recursion_core.routes import contract as c, usage
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.service import RouteService


def route(name):
    return {"engine": "codex", "model": "m", "connection": {"kind": "subscription", "id": name}}


def request():
    return {"contract": c.CONTRACT_VERSION, "request_id": "r", "prompt": "hi",
            "tenant": "t", "deadline_s": 10, "route": route("a")}


class RouteStreams(unittest.TestCase):
    def run_stream(self, *messages):
        process = Mock()
        process.read_line.side_effect = [json.dumps(m) for m in messages] + [None]
        adapter = CodexAdapter(Mock(return_value=process), lambda: 0, Mock(), {})
        return adapter.run(request(), 10)

    def test_early_turn_completion(self):
        item = {"type": "agentMessage", "text": "ready"}
        result = self.run_stream(
            {"id": 1, "result": {}}, {"id": 2, "result": {}},
            {"id": 3, "result": {"thread": {"id": "t"}}},
            {"method": "item/completed", "params": {"item": item}},
            {"method": "turn/completed", "params": {"turn": {"id": "u", "status": "completed"}}},
            {"id": 4, "result": {"turn": {"id": "u"}}})
        self.assertEqual((result["code"], result["text"]), (None, "ready"))
        self.assertEqual([e["data"].get("not_read") for e in result["events"]], ["no_report"])

    def test_stale_early_completion_does_not_mask_new_turn_failure(self):
        result = self.run_stream(
            {"id": 1, "result": {}}, {"id": 2, "result": {}},
            {"id": 3, "result": {"thread": {"id": "t"}}},
            {"method": "turn/completed", "params": {"turn": {"id": "old", "status": "completed"}}},
            {"id": 4, "result": {"turn": {"id": "new"}}},
            {"method": "turn/completed", "params": {"turn": {
                "id": "new", "status": "failed", "error": {"codexErrorInfo": "usageLimitExceeded"},
            }}})
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertEqual(result["limit"]["scope"], "connection")

    def test_stale_early_completion_keeps_matching_early_turn(self):
        item = {"type": "agentMessage", "text": "fresh"}
        result = self.run_stream(
            {"id": 1, "result": {}}, {"id": 2, "result": {}},
            {"id": 3, "result": {"thread": {"id": "t"}}},
            {"method": "turn/completed", "params": {"turn": {
                "id": "old", "status": "failed", "error": {"codexErrorInfo": "usageLimitExceeded"},
            }}},
            {"method": "item/completed", "params": {"item": item}},
            {"method": "turn/completed", "params": {"turn": {"id": "new", "status": "completed"}}},
            {"id": 4, "result": {"turn": {"id": "new"}}})
        self.assertEqual((result["code"], result["text"]), (None, "fresh"))

    def test_idless_completion_accepted_before_and_after_turn_start(self):
        item = {"type": "agentMessage", "text": "ok"}
        completion = {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}
        start_reply = {"id": 4, "result": {"turn": {"id": "new"}}}
        for tail in (
            ({"method": "item/completed", "params": {"item": item}}, completion, start_reply),
            (start_reply, {"method": "item/completed", "params": {"item": item}}, completion),
        ):
            with self.subTest(early=tail[1] is completion):
                result = self.run_stream(
                    {"id": 1, "result": {}}, {"id": 2, "result": {}},
                    {"id": 3, "result": {"thread": {"id": "t"}}},
                    *tail)
                self.assertEqual((result["code"], result["text"]), (None, "ok"))

    def test_empty_tag_keeps_nested_limit(self):
        error = {"code": -32000, "codexErrorInfo": "", "data": {"codexErrorInfo": "usageLimitExceeded"}}
        result = self.run_stream({"id": 1, "result": {}}, {"id": 2, "error": error})
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertEqual(result["limit"]["scope"], "connection")

    def test_trail_keeps_usage_in_attempt_order(self):
        def attempt(req, deadline):
            key = c.connection_key(req["route"])
            counts = {"input_tokens": usage.measure(7, "known", "observed")}
            event = usage.event("engine", {"turn": usage.payload(key, "m", "turn", counts)})
            if key == "subscription:c":
                return c.result("r", None, events=[event])
            return c.result("r", c.PLAN_LIMIT, limit=c.limit_signal("connection", "engine"), events=[event])

        def clock():
            return 0

        for names, kinds in (("b", ["usage", "usage", "fallback"]),
                             ("bc", ["usage", "usage", "fallback", "fallback", "usage"])):
            with self.subTest(names=names):
                limits = {"on_limit": "fallback", "fallback": [route(n) for n in names]}
                service = RouteService({"codex": Mock(run=attempt)}, ConnectionBreaker(clock), clock, limits=limits)
                events = service.handle(request())["events"]
                self.assertEqual([e["kind"] for e in events], kinds)
                usage_events = [e for e in events if e["kind"] == "usage"]
                self.assertEqual([e["data"]["spans"]["turn"]["connection_id"] for e in usage_events],
                                 ["subscription:" + n for n in "a" + names])


if __name__ == "__main__":
    unittest.main()
