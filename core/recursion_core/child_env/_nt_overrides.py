"""Windows child-environment override snapshot and validation helpers."""

from __future__ import annotations

from collections.abc import Callable, Mapping


def apply_nt_overrides(
    found: dict[str, object],
    overrides: Mapping[str, str] | None,
    *,
    inherited: Mapping[str, str],
    denied_folds: set[str],
    home_folds: set[str],
    denied_pattern,
    refuse_ambiguous: Callable[[Mapping[object, object]], None],
    refused_exc: type[Exception],
) -> None:
    """Snapshot, validate, and merge Windows environment overrides into ``found``."""

    changes = dict(overrides) if overrides is not None else {}
    for name, value in changes.items():
        if not isinstance(name, str) or not isinstance(value, str) or not name or "=" in name or "\0" in name + value:
            raise refused_exc(None, "override_malformed")
    if changes:
        refuse_ambiguous(changes)
    for name, value in changes.items():
        fold = name.casefold()
        if denied_pattern.search(name) or fold in denied_folds or fold in ("home", "path") or fold in home_folds:
            raise refused_exc(name, "override_denied")
        canonical = inherited.get(fold)
        if canonical is None:
            raise refused_exc(name, "override_not_allowed")
        found[canonical] = value
