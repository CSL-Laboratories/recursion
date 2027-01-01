"""Lazy adapter for the compact JSONL subset of compliance attestations."""

from recursion_core.plugin_security import _native_dispatch as dispatch


def try_seal(data, predicate_type):
    try:
        scan = dispatch.impl("compliance_seal_jsonl")
    except dispatch.NativeDispatchError as exc:
        if exc.code not in ("E_NATIVE_REQUIRED", dispatch.E_NATIVE_UNAVAILABLE):
            raise
        return None
    # Without a wheel, go straight to the full parser. The compact Python
    # reference is for direct dispatch calls and independent shadow checks.
    if scan is dispatch._compliance_seal_jsonl:
        return None
    result = scan(data)
    if result is None:
        return None
    count, first, last, seal = result
    return dict(line_count=count, first_digest=first, last_digest=last,
                predicateType=predicate_type, seal=seal)
