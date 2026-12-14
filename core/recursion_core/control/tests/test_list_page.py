"""run.list through ``list_page``: the same answers as paging ``list()``, with at most ``limit + 1`` copies (Rex-3).

The oracle is the API over a registry that replaces ``list``: ``list_page`` answers None for it, so the API
pages ``list()`` exactly as master did. No existing fake or test changes.
"""

from __future__ import annotations

import copy
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import registry as registry_module
from recursion_core.control.api import LIST_LIMIT_MAX
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control.tests.fakes import make_api, started


class ListOnly(InMemoryRunRegistry):
    def list(self):
        return super().list()


class Down(InMemoryRunRegistry):
    down = False

    def list(self):
        if self.down:
            raise OSError("disk")
        return super().list()


def seeded(registry, count):
    api = make_api(registry=registry)[0]
    ids = [started(api) for _ in range(count)]
    return api, ids


class ListPageTest(unittest.TestCase):
    def test_every_page_equals_the_list_path(self):
        for count in (0, 1, 2, 5, 9, 12):
            fast, ids = seeded(InMemoryRunRegistry(), count)
            slow, same = seeded(ListOnly(), count)
            self.assertEqual(ids, same)
            for limit in sorted({1, 2, 3, max(count, 1), count + 1, LIST_LIMIT_MAX}) + [None]:
                for after in [None, "run-999", *ids]:
                    params = {} if limit is None else {"limit": limit}
                    if after is not None:
                        params["after"] = after
                    self.assertEqual(fast.call("run.list", dict(params)), slow.call("run.list", dict(params)),
                                     (count, params))

    def test_a_page_copies_at_most_limit_plus_one_runs(self):
        registry = InMemoryRunRegistry()
        ids = sorted(seeded(registry, 50)[1])
        with mock.patch.object(registry_module.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            known, runs = registry.list_page("run-10", 3)
        self.assertTrue(known)
        start = ids.index("run-10") + 1
        self.assertEqual([run["run_id"] for run in runs], ids[start:start + 4])
        self.assertEqual(deep.call_count, 4)
        self.assertEqual(registry.list_page("run-999", 3), (False, []))

    def test_a_registry_that_replaces_list_is_paged_through_that_list(self):
        self.assertIsNone(ListOnly().list_page(None, 2))
        replaced = InMemoryRunRegistry()
        replaced.list = lambda: []
        self.assertIsNone(replaced.list_page(None, 2))
        api, _ = seeded(Down(), 3)
        api._registry.down = True
        for params in ({}, {"limit": 2}, {"limit": 2, "after": "run-1"}):
            self.assertEqual(api.call("run.list", params), {"code": "registry_unavailable", "detail": "list:OSError"})

    def test_a_pager_that_fails_or_answers_oddly(self):
        class Failing(InMemoryRunRegistry):
            def list_page(self, after, limit):
                raise OSError("disk")

        class Odd(InMemoryRunRegistry):
            def list_page(self, after, limit):
                return SimpleNamespace()

        api, _ = seeded(Failing(), 2)
        self.assertEqual(api.call("run.list", {"limit": 1}), {"code": "registry_unavailable", "detail": "list:OSError"})
        self.assertEqual(api.call("run.list", {})["code"], "ok")  # no limit: list() as before
        odd, _ = seeded(Odd(), 3)
        plain, _ = seeded(ListOnly(), 3)
        self.assertEqual(odd.call("run.list", {"limit": 2}), plain.call("run.list", {"limit": 2}))

    def test_the_durable_registry_pages_itself(self):
        from recursion_core.daemon.control_adapter import DurableRunRegistry

        store = SimpleNamespace(control_all=lambda: [], control_put=lambda run_id, text: None)
        durable = DurableRunRegistry(store)
        fast, ids = seeded(durable, 4)
        slow, _ = seeded(ListOnly(), 4)
        page = fast.call("run.list", {"limit": 2, "after": ids[0]})
        oracle = slow.call("run.list", {"limit": 2, "after": ids[0]})
        self.assertEqual(sorted(page), sorted(oracle))  # the durable marker is random: compare what pages
        self.assertEqual([run["run_id"] for run in page["runs"]], [run["run_id"] for run in oracle["runs"]])
        self.assertEqual(page.get("next_after"), oracle.get("next_after"))
        self.assertIsNotNone(durable.list_page(None, 2))


if __name__ == "__main__":
    unittest.main()
