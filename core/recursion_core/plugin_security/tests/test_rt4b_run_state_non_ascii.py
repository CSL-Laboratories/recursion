"""RT4-B test for non-ASCII run_id in ApprovalGate.run_state with a store."""

from __future__ import annotations

import unittest

from recursion_core.approvals.tests.test_queue import needs_fakes
from recursion_core.approvals.tests.test_review11 import _Shared


@needs_fakes
class NonAsciiRunStateTests(_Shared):
    def test_a_non_ascii_run_id_has_no_state_with_a_store(self) -> None:
        self.assertIsNone(self.gate.run_state("caf\xe9"))


if __name__ == "__main__":
    unittest.main()
