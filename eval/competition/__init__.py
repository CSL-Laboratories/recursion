"""Deterministic competition eval runner (PR-W4.1): task protocol, adapters, supervisor, attribution, receipts.

Nothing here is product code and nothing here claims a public benchmark score. The adapters under
``adapters/`` are synthetic, offline conformance fixtures shaped like their suites; a real score needs the
suite's own official, pinned grader. ``COMPETITION-PROTOCOL.md`` says what is measured and how it is scored,
and ``FROZEN.sha256`` (this folder, separate from ``eval/FROZEN.sha256``) pins it with the scoring code.

Standard library only, no network, no telemetry import: the optional telemetry attribution path is a
subprocess contract (``attribution.py``), used only when asked for.
"""
from __future__ import annotations

OFFLINE_FIXTURE_MARKER = "offline-conformance-fixture"
