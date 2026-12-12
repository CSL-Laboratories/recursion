"""F-03: ``CommitFence`` never leaves its lock held when an interrupt lands at the holder write.

A subclass replaces the ``_holder`` slot with a property, so a ``KeyboardInterrupt`` can be raised exactly where
``__enter__`` or ``__exit__`` writes the holder.
"""
import threading
import unittest

from recursion_core.plugin_security.protocol import CommitFence


class _Trip(CommitFence):
    __slots__ = ()
    arm = None  # "enter" or "exit": the next holder write of that kind raises KeyboardInterrupt

    @property
    def _holder(self):
        return CommitFence._holder.__get__(self)

    @_holder.setter
    def _holder(self, value):
        if (_Trip.arm == "enter" and value is not None) or (_Trip.arm == "exit" and value is None):
            _Trip.arm = None
            raise KeyboardInterrupt("interrupt at the holder write")
        CommitFence._holder.__set__(self, value)


class CommitFenceInterruptTests(unittest.TestCase):
    def tearDown(self):
        _Trip.arm = None

    def assert_free(self, fence):
        self.assertTrue(fence._lock.acquire(blocking=False), "the fence's lock was left held")
        fence._lock.release()

    def assert_drains(self, fence):
        done = threading.Event()
        worker = threading.Thread(target=lambda: (fence.drain(), done.set()), daemon=True)
        worker.start()
        worker.join(2.0)
        self.assertTrue(done.is_set(), "drain() did not return after the interrupted section")

    def test_an_interrupt_on_enter_leaves_the_fence_free(self):
        fence = _Trip()
        _Trip.arm = "enter"
        with self.assertRaises(KeyboardInterrupt):
            with fence:
                self.fail("the body ran")
        self.assert_free(fence)

    def test_an_interrupt_on_exit_still_frees_the_fence(self):
        fence = _Trip()
        with self.assertRaises(KeyboardInterrupt):
            with fence:
                _Trip.arm = "exit"
        self.assert_free(fence)

    def test_drain_returns_after_an_interrupted_section(self):
        for arm in ("enter", "exit"):
            with self.subTest(arm=arm):
                fence = _Trip()
                with self.assertRaises(KeyboardInterrupt):
                    if arm == "enter":
                        _Trip.arm = arm
                    with fence:
                        _Trip.arm = arm
                self.assert_drains(fence)

    def test_an_uninterrupted_section_is_as_before(self):  # control
        fence = CommitFence()
        with fence:
            with self.assertRaises(RuntimeError):
                fence.__enter__()
        self.assert_free(fence)
        self.assert_drains(fence)


if __name__ == "__main__":
    unittest.main()
