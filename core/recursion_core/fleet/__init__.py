"""Lazy access to fleet services and immutable decisions."""

__all__ = (
    "AdmissionDecision", "ArbitrationResult", "OracleResult", "TaintEvent",
    "wire_admission", "quota_broker", "blackboard", "taint_airlock", "arbitration",
)


def __getattr__(name):
    # Load a concrete member first. A bare from-list lookup on a missing
    # package attribute would recurse into this hook.
    if name in ("wire_admission", "AdmissionDecision"):
        from recursion_core.fleet.wire_admission import AdmissionDecision
        from recursion_core.fleet import wire_admission
        return wire_admission if name == "wire_admission" else AdmissionDecision
    if name in ("arbitration", "ArbitrationResult", "OracleResult"):
        from recursion_core.fleet.arbitration import ArbitrationResult, OracleResult
        from recursion_core.fleet import arbitration
        if name == "arbitration":
            return arbitration
        return ArbitrationResult if name == "ArbitrationResult" else OracleResult
    if name in ("taint_airlock", "TaintEvent"):
        from recursion_core.fleet.taint_airlock import TaintEvent
        from recursion_core.fleet import taint_airlock
        return taint_airlock if name == "taint_airlock" else TaintEvent
    if name == "quota_broker":
        import recursion_core.fleet.quota_broker
        from recursion_core.fleet import quota_broker
        return quota_broker
    if name == "blackboard":
        import recursion_core.fleet.blackboard
        from recursion_core.fleet import blackboard
        return blackboard
    raise AttributeError(name)
