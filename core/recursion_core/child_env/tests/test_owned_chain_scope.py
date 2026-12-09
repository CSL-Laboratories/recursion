"""child_env.policy owned_chain_scope: one wrapper-pin walk asks each chain once, from a dict local to it (Rex-4).

No ``lru_cache``: nothing is kept after the walk, so a long-lived daemon neither grows nor answers from an
earlier walk. ``_manifest`` with ``require_owned`` gives the same rows or the same refusal as before.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from recursion_core.child_env import policy
from recursion_core.subscription_routes import wrapper_pin


def outcome(walk):
    try:
        return ("rows", walk())
    except wrapper_pin.WrapperPinRefused as exc:
        return ("refused", str(exc))


class OwnedChainScopeTest(unittest.TestCase):
    def test_inside_a_scope_each_path_is_walked_once_and_never_after(self):
        walks = []
        with mock.patch.object(policy, "_owned_chain_walk", side_effect=lambda path: walks.append(path) or True):
            with policy.owned_chain_scope():
                for _ in range(3):
                    self.assertTrue(policy._owned_chain("/a/b"))
                self.assertTrue(policy._owned_chain("/a/c"))
            self.assertIsNone(policy._CHAIN_SCOPE.get())
            self.assertTrue(policy._owned_chain("/a/b"))
            with policy.owned_chain_scope():
                self.assertTrue(policy._owned_chain("/a/b"))
        self.assertEqual(walks, ["/a/b", "/a/c", "/a/b", "/a/b"])

    def test_manifest_gives_the_same_rows_or_refusal_with_fewer_walks(self):
        root = tempfile.mkdtemp(prefix="rex4-pin-")
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        os.chmod(root, 0o700)
        for folder in ("lib", os.path.join("lib", "deep"), "bin"):
            os.makedirs(os.path.join(root, folder), exist_ok=True)
            for n in range(5):
                with open(os.path.join(root, folder, f"f{n}.js"), "w", encoding="ascii") as handle:
                    handle.write(str(n))
        real = policy._owned_chain_walk
        counts = []
        for walk in (lambda: wrapper_pin._manifest_walk(root, (), False, require_owned=True),
                     lambda: wrapper_pin._manifest(root, (), False, require_owned=True)):
            seen = []
            with mock.patch.object(policy, "_owned_chain_walk", side_effect=lambda path: seen.append(path) or real(path)):
                counts.append((outcome(walk), len(seen)))
        (before, walked_before), (after, walked_after) = counts
        self.assertEqual(after, before)
        self.assertLessEqual(walked_after, walked_before)
        self.assertEqual(wrapper_pin._manifest(root, (), True), wrapper_pin._manifest_walk(root, (), True))


if __name__ == "__main__":
    unittest.main()
