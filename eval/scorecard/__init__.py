"""Signed, reproducible competition scorecards: pre-registered plan, exact statistics, ZIP bundle, verifier.

``register.py`` writes the signed plan before any run; ``stats.py`` holds the exact paired tests;
``bundle.py`` builds a byte-reproducible ZIP from the plan and the primary receipts; ``verify_bundle.py``
checks a bundle offline and replays every table from its receipts. The HMAC key in ``register.py`` is an
example for offline conformance fixtures only and must never sign a published scorecard.
"""
from __future__ import annotations
