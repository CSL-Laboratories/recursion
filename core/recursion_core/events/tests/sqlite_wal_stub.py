"""One stub for the test modules that open a real store: they test other behaviour, so they run on a stubbed
repaired SQLite version whatever SQLite this Python has (every store refuses an SQLite with the WAL-reset bug:
daemon/tests/test_sqlite_wal_bug.py). A module binds it with one import line before its __main__ guard:

    from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

The gate runs a file with a __main__ guard as a script, so unittest finds setUpModule on __main__. A child
process does not inherit the stub; its own source sets sqlite3.sqlite_version itself.

The stub stays for the life of the test process and is not undone by a module cleanup: a module that runs its
own tests again in a nested suite (daemon/tests/test_settings.py, ANewRowNeedsNoTestEdit) ends that suite with
unittest's doModuleCleanups, which runs every module cleanup registered so far, so a cleanup here would end the
stub for the tests that run after it. The gate runs each test file in its own process.
"""
import sqlite3

REPAIRED = "3.53.1"   # from 3.53.0 every SQLite release carries the repair
FOUND = sqlite3.sqlite_version   # this Python's own SQLite, as it was before any stub


def setUpModule():
    sqlite3.sqlite_version = REPAIRED
