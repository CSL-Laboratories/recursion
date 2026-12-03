"""One share of the simulated-Windows run of the other core suites (CSL-785, CSL-909).

Every share file is the same; its number comes from its name. test_simulated_windows.py decides which suites a
share runs (share_of: by path alone) and checks that the shares together run every other core suite, each once.
"""

from __future__ import annotations

import unittest

from recursion_core.child_env.tests import test_simulated_windows as simulated

SimulatedWindowsShareTests = simulated.share_case(__file__)

if __name__ == "__main__":
    unittest.main(verbosity=2)
