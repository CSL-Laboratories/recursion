"""RT4-B tests for non-blocking/nofollow wrapper_pin hashing and conflicting --model flags."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.subscription_routes import policy, wrapper_pin


class WrapperHashAndModelFlagTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"), "POSIX FIFO test")
    def test_a_fifo_at_the_hashed_path_never_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "pipe"
            os.mkfifo(fifo, 0o600)
            outcome: dict = {}

            def run() -> None:
                try:
                    with mock.patch.object(wrapper_pin.os.path, "isfile", return_value=True):
                        outcome["val"] = wrapper_pin._hash_regular(str(fifo), "launcher")
                except BaseException as exc:
                    outcome["exc"] = exc

            t = threading.Thread(target=run, daemon=True)
            t.start()
            t.join(2.0)
            self.assertFalse(t.is_alive(), "hashing a FIFO blocked")
            self.assertIsInstance(outcome.get("exc"), wrapper_pin.WrapperPinRefused)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "POSIX O_NOFOLLOW test")
    def test_a_link_swapped_in_after_the_check_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.txt"
            target.write_bytes(b"secret")
            link = Path(tmp) / "swapped"
            os.symlink(target, link)
            with mock.patch.object(wrapper_pin.os.path, "islink", return_value=False):
                with self.assertRaises((OSError, wrapper_pin.WrapperPinRefused)):
                    wrapper_pin._hash_regular(str(link), "launcher")

    def test_a_later_conflicting_model_flag_refuses(self) -> None:
        self.assertFalse(policy._argv_binds_model(["opencode", "run", "--model", "m1", "--model", "m2"], "m1"))

    def test_a_conflicting_model_equals_flag_refuses(self) -> None:
        self.assertFalse(policy._argv_binds_model(["opencode", "run", "--model=m1", "--model=m2"], "m1"))

    def test_the_same_model_twice_and_a_positional_model_still_bind(self) -> None:
        self.assertTrue(policy._argv_binds_model(["opencode", "run", "--model", "m1", "--model=m1"], "m1"))
        self.assertTrue(policy._argv_binds_model(["opencode", "run", "chatgpt/test-model"], "chatgpt/test-model"))


if __name__ == "__main__":
    unittest.main()
