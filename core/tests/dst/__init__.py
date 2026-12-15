"""Whole-daemon deterministic simulation testing (DST) for Recursion's core seams.

Tests only: nothing here ships in the wheel (the package root is ``core/recursion_core``). The
harness drives the live ``events.db.FakeStore``, ``gui.surface_ir.SurfaceAuthority`` and
``plugin_host.polyglot_abi.Ring`` under one integer clock, a seeded fault plan and an invariant
check after every step. Standard library only.

Run from the repository root with ``core`` on ``PYTHONPATH``::

    python -m unittest discover -s core/tests/dst -t core -v
    python -m tests.dst.campaign --seeds 0..1999 --workers 4
"""
