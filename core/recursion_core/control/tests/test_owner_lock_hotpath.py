"""Ownership indexing keeps nesting, refusal atomicity, and cross-thread ownership."""
import random
import threading
import time
import unittest

from recursion_core.control.registry import LockNotHeld, LockOrderError, OwnerLockTable


class OwnerLockHotpathTests(unittest.TestCase):
    def test_random_operations_match_scan_model(self):
        rng = random.Random(48183)
        table = OwnerLockTable()
        owners, counts = {}, {}
        for _ in range(2000):
            owner = rng.choice(["one", "two", "three"])
            acquire = rng.randrange(2) == 0
            pool = [str(i) for i in range(12) if not acquire or owners.get(str(i)) in (None, owner)]
            keys = rng.choices(pool, k=rng.randrange(5)) if pool else []
            ordered = sorted(set(keys))
            held = [key for key, who in owners.items() if who == owner]
            fresh = [key for key in ordered if owners.get(key) != owner]
            if acquire and held and fresh and min(fresh) < max(held):
                with self.assertRaises(LockOrderError) as caught:
                    table.acquire(owner, keys)
                self.assertEqual((caught.exception.needed, caught.exception.held), (min(fresh), max(held)))
            elif not acquire and any(owners.get(key) != owner for key in ordered):
                first = next(key for key in ordered if owners.get(key) != owner)
                with self.assertRaises(LockNotHeld) as caught:
                    table.release(owner, keys)
                self.assertEqual(caught.exception.args, (first,))
            elif acquire:
                table.acquire(owner, keys)
                for key in ordered:
                    counts[key] = counts.get(key, 0) + 1
                    owners[key] = owner
            else:
                table.release(owner, keys)
                for key in ordered:
                    counts[key] -= 1
                    if not counts[key]:
                        del counts[key], owners[key]
            self.assertEqual(table.held_keys(), sorted(owners))
            self.assertEqual(table._count, counts)
            self.assertEqual(table._owner, owners)
            self.assertEqual(table._held_by_owner,
                             {who: {k for k, v in owners.items() if v == who} for who in set(owners.values())})

    def test_unhashable_owner_subclass_keeps_scan_semantics(self):
        class Token(str):
            __hash__ = None
        table = OwnerLockTable()
        table.acquire("owner", ["b"])
        table.acquire(Token("owner"), ["b", "c"])
        with self.assertRaises(LockOrderError):
            table.acquire("owner", ["a"])
        table.release(Token("owner"), ["b", "c"])
        self.assertEqual(table.held_keys(), ["b"])
        table.release("owner", ["b"])
        self.assertEqual(table.held_keys(), [])

    def test_empty_and_invalid_operations_keep_no_index_entries(self):
        table = OwnerLockTable()
        for owner in (None, "", 3):
            with self.assertRaisesRegex(ValueError, "owner"):
                table.acquire(owner, [])
        table.acquire("owner", [])
        table.release("unknown", [])
        self.assertEqual(table._held_by_owner, {})
        table.acquire("owner", ["a", "a"])
        with self.assertRaises(LockNotHeld):
            table.release("owner", ["a", "b"])
        self.assertEqual(table.owner_of("a"), "owner")
        table.release("owner", ["a"])
        self.assertEqual(table._held_by_owner, {})

    def test_other_key_types_keep_original_order_checks(self):
        table = OwnerLockTable()
        table.acquire("owner", [2, 3])
        with self.assertRaises(LockOrderError) as caught:
            table.acquire("owner", [1])
        self.assertEqual((caught.exception.needed, caught.exception.held), (1, 3))
        table.release("owner", [2, 3])
        self.assertEqual(table.held_keys(), [])

    def test_contended_and_disjoint_keys_with_nested_owners(self):
        table = OwnerLockTable()
        gate = threading.Barrier(8)
        guard = threading.Lock()
        active, errors = set(), []
        visits = [0] * 8

        def worker(number):
            owner = "owner-" + str(number)
            keys = ["shared", "private-" + str(number)]
            try:
                gate.wait(20)
                for turn in range(150):
                    table.acquire(owner, keys)
                    table.acquire(owner, ["shared"])
                    with guard:
                        self.assertEqual(active, set())
                        active.add(owner)
                    if turn % 10 == 0:
                        time.sleep(0)
                    self.assertEqual(table.owner_of("shared"), owner)
                    table.release(owner, ["shared"])
                    with guard:
                        self.assertEqual(active, {owner})
                        active.remove(owner)
                        visits[number] += 1
                    table.release(owner, keys)
            except BaseException as error:
                with guard:
                    errors.append(error)

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
            self.assertFalse(thread.is_alive(), "owner lock deadlock")
        if errors:
            raise errors[0]
        self.assertEqual(visits, [150] * 8)
        self.assertEqual(table.held_keys(), [])
        self.assertEqual(table._held_by_owner, {})

    def test_reentry_from_another_thread_and_waiter(self):
        table = OwnerLockTable()
        table.acquire("same-owner", ["b"])
        waiting, entered, release = threading.Event(), threading.Event(), threading.Event()
        errors = []

        def reenter():
            try:
                table.acquire("same-owner", ["b", "c"])
                entered.set()
                self.assertTrue(release.wait(20))
                table.release("same-owner", ["b", "c"])
            except BaseException as error:
                errors.append(error)

        def waiter():
            try:
                waiting.set()
                table.acquire("next-owner", ["b"])
                table.release("next-owner", ["b"])
            except BaseException as error:
                errors.append(error)

        first = threading.Thread(target=reenter, daemon=True)
        second = threading.Thread(target=waiter, daemon=True)
        first.start()
        self.assertTrue(entered.wait(20))
        second.start()
        self.assertTrue(waiting.wait(20))
        table.release("same-owner", ["b"])
        self.assertEqual(table.owner_of("b"), "same-owner")
        release.set()
        for thread in (first, second):
            thread.join(20)
            self.assertFalse(thread.is_alive())
        if errors:
            raise errors[0]
        self.assertEqual(table._held_by_owner, {})


if __name__ == "__main__":
    unittest.main()
