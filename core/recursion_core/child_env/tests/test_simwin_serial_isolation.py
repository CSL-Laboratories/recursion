"""Regression tests verifying SERIAL_TESTS isolation inside simulated-Windows shares."""

from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path

from recursion_core.child_env.tests import test_simulated_windows as simwin


class SimwinSerialIsolationTests(unittest.TestCase):
    def test_load_serial_tests_includes_ui_fps_and_mcp_deadline_suites(self) -> None:
        serial = simwin._load_serial_tests()
        self.assertIn("core/recursion_core/gui/tests/test_gv8b_live_surface_fps.py", serial)
        self.assertIn("core/recursion_core/gui/tests/test_root_package_test_ui.py", serial)
        self.assertIn("core/recursion_core/control/mcp/client/tests/test_ending_open_progress_and_marks.py", serial)

    def test_run_share_suites_executes_serial_suites_alone_after_pool_drains(self) -> None:
        p1 = simwin.CORE / "pkg" / "tests" / "test_fast_a.py"
        p2 = simwin.CORE / "pkg" / "tests" / "test_fast_b.py"
        s1 = simwin.CORE / "recursion_core" / "gui" / "tests" / "test_gv8b_live_surface_fps.py"
        s2 = simwin.CORE / "recursion_core" / "gui" / "tests" / "test_root_package_test_ui.py"
        serial_set = frozenset({
            "core/recursion_core/gui/tests/test_gv8b_live_surface_fps.py",
            "core/recursion_core/gui/tests/test_root_package_test_ui.py",
        })

        lock = threading.Lock()
        active = 0
        serial_max_concurrency: dict[str, int] = {}
        events: list[tuple[str, str]] = []
        parallel_barrier = threading.Barrier(2)

        def _fake_runner(path_str: str) -> dict:
            nonlocal active
            name = Path(path_str).name
            is_serial = name in ("test_gv8b_live_surface_fps.py", "test_root_package_test_ui.py")
            with lock:
                active += 1
                cur = active
                events.append(("start", name))
                if is_serial:
                    serial_max_concurrency[name] = max(serial_max_concurrency.get(name, 0), cur)
            try:
                if not is_serial:
                    parallel_barrier.wait(timeout=2.0)
                else:
                    time.sleep(0.01)
                return {"run": 1, "errors": [], "failures": [], "skipped": 0, "name": name}
            finally:
                with lock:
                    events.append(("end", name))
                    active -= 1

        results = simwin._run_share_suites(
            (s1, p1, s2, p2),
            workers=2,
            runner=_fake_runner,
            serial_tests=serial_set,
        )
        self.assertEqual(set(results.keys()), {s1, p1, s2, p2})
        self.assertEqual(serial_max_concurrency, {
            "test_gv8b_live_surface_fps.py": 1,
            "test_root_package_test_ui.py": 1,
        })
        last_parallel_end = max(
            idx for idx, (kind, name) in enumerate(events)
            if kind == "end" and name in ("test_fast_a.py", "test_fast_b.py")
        )
        first_serial_start = min(
            idx for idx, (kind, name) in enumerate(events)
            if kind == "start" and name in ("test_gv8b_live_surface_fps.py", "test_root_package_test_ui.py")
        )
        self.assertGreater(first_serial_start, last_parallel_end)


if __name__ == "__main__":
    unittest.main()
