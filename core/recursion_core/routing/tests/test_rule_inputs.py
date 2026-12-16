import unittest
from concurrent.futures import ThreadPoolExecutor

from recursion_core.routing import decide, load_config


DETECTION = {"engines": {name: {"routable": True, "reason": None}
                         for name in ("codex", "opencode")}}


def config(engine, when):
    raw = {
        "version": 1,
        "logins": [{"id": "main", "kind": "subscription", "vendor": "openai",
                    "connection_id": "team", "engines": ["codex", "opencode"]}],
        "rules": [{"id": "first", "when": when, "route": {"engine": engine, "model": "fast"}}],
        "default": {"engine": "codex"},
    }
    route = {"model": "standard", "connection": {"kind": "subscription", "id": "team"}}
    return load_config(raw, {"codex": {"route": route}, "opencode": None}, {})


class RuleInputs(unittest.TestCase):
    def test_null_route(self):
        cfg = config("opencode", {"task_kind": ["build"]})
        result = decide(cfg, DETECTION, {"task_kind": "build"})
        self.assertEqual(result["candidates"][0]["skipped"], "route_not_configured")
        self.assertEqual(result["engine"], "codex")
        pick = decide(cfg, DETECTION, {"hand_pick": {"engine": "opencode"}})
        self.assertFalse(pick["ok"])
        self.assertEqual(pick["reason"], "route_not_configured")

    def test_tag_refresh(self):
        cfg = config("codex", {"task_kind": ["review"], "tags_all": ["fast"]})

        class Task(dict):
            def get(self, key, default=None):
                if key == "hand_pick":
                    worker.submit(self.refresh).result(timeout=5)
                return super().get(key, default)

            def refresh(self):
                self["task_kind"] = "build"
                self["tags"][:] = ["fast"]

        task = Task(task_kind="review", tags=["slow"])
        with ThreadPoolExecutor(max_workers=1) as worker:
            result = decide(cfg, DETECTION, task)
        self.assertEqual(task["tags"], ["fast"])
        self.assertEqual(result["reason"], "default")


if __name__ == "__main__":
    unittest.main()
