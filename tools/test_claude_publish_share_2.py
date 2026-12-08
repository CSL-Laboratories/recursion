"""One share of the trusted-publisher and outbox test suite (CSL-414, CSL-935).

Every share file is identical; its share index comes from its file name.
tools/test_claude_fixer_publish.py defines the test cases, assigns each test
method to one share, and verifies that the shares together run every publish
test method once with no gaps or duplicates.
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

_SUITE_CACHE_KEY = "_claude_fixer_publish_suite"


def _load_publish_suite():
    path = Path(__file__).resolve().with_name("test_claude_fixer_publish.py")
    existing = sys.modules.get(_SUITE_CACHE_KEY)
    if existing is not None and Path(getattr(existing, "__file__", "")).resolve() == path:
        return existing
    spec = importlib.util.spec_from_file_location(_SUITE_CACHE_KEY, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[_SUITE_CACHE_KEY] = module
    spec.loader.exec_module(module)
    return module


_publish = _load_publish_suite()
SHARE = _publish.share_index_from_path(__file__)


def load_tests(loader, standard_tests, pattern):
    return _publish.share_suite(SHARE, loader=loader)


if __name__ == "__main__":
    unittest.main(verbosity=1)
