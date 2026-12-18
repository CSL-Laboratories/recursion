import unittest

from recursion_core.routes import ConnectionBreaker, RouteService, contract as c
from recursion_core.routes.engines.opencode import Parser


class LimitInputs(unittest.TestCase):
    def test_notice_scope(self):
        route = {"engine": "codex", "model": "m",
                 "connection": {"kind": "subscription", "id": "team#model:blue"}}
        request = {"contract": c.CONTRACT_VERSION, "request_id": "r", "tenant": "t",
                   "prompt": "hello", "deadline_s": 10, "route": route}
        for scope in ("connection", "model"):
            breaker = ConnectionBreaker(lambda: 0)
            signal = c.limit_signal(scope, "window", model="m")
            breaker.record(c.connection_key(route), "m", "t", c.result("a", c.PLAN_LIMIT, limit=signal))
            service = RouteService({"codex": object()}, breaker, lambda: 0)
            result = service.handle(request)
            self.assertEqual(result["code"], c.BREAKER_OPEN)
            self.assertEqual(result["limit_notice"]["scope"], scope)

    def test_reset_range(self):
        for value in (10 ** 400, True):
            with self.subTest(value=value):
                signal = c.limit_signal("connection", "window", reset_at=value)
                self.assertIsNone(signal["reset_at"])
                result = c.result("a", c.PLAN_LIMIT, limit=signal)
                breaker = ConnectionBreaker(lambda: 0, cooldown_s=15)
                breaker.record("subscription:team", "m", "t", result)
                self.assertEqual(result["retry_at"], 15)

    def test_stream_padding(self):
        parser = Parser(connection_id="subscription:team", model=None)
        line = b'{"type":"error","error":{"type":"api","status":429}}'
        for raw in (b"\v" + line, line + b"\f\r\n"):
            drafts = parser.feed(raw)
            self.assertEqual([d["type"] for d in drafts], ["engine.output"])
        parser.end(0)
        self.assertIsNone(parser.route_result("r")["code"])
        self.assertEqual(parser.anomalies, ["line 1: not_json", "line 2: not_json"])
        valid = Parser(connection_id="subscription:team", model=None)
        valid.feed(b"\t" + line + b" \r\n")
        valid.end(1)
        self.assertEqual(valid.route_result("r")["code"], c.PLAN_LIMIT)


if __name__ == "__main__":
    unittest.main()
