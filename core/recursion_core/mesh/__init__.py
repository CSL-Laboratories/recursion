E_MESH_PQ_DEGRADED = "E_MESH_PQ_DEGRADED"
E_MESH_CHAR_CRDT_BANNED = "E_MESH_CHAR_CRDT_BANNED"
E_MESH_BANNED_CRYPTO = "E_MESH_BANNED_CRYPTO"
E_MESH_STORE2_UNAVAILABLE = "E_MESH_STORE2_UNAVAILABLE"
E_MESH_PCS_UNAVAILABLE = "E_MESH_PCS_UNAVAILABLE"
E_STORM_MERGE_TREE_CONFLICT = "E_STORM_MERGE_TREE_CONFLICT"
E_RSL_FENCE_STALE = "E_RSL_FENCE_STALE"
E_CACHE_POISON_REFUSED = "E_CACHE_POISON_REFUSED"
E_MULTISIG_THRESHOLD_UNMET = "E_MULTISIG_THRESHOLD_UNMET"
E_MULTISIG_BANNED_THRESHOLD = "E_MULTISIG_BANNED_THRESHOLD"
E_MULTISIG_BACKEND_UNAVAILABLE = "E_MULTISIG_BACKEND_UNAVAILABLE"
E_BAO_CHUNK_VERIFY = "E_BAO_CHUNK_VERIFY"
E_IBLT_DECODE_POISON = "E_IBLT_DECODE_POISON"
E_DSSE_KEY_NOT_HW_ATTESTED = "E_DSSE_KEY_NOT_HW_ATTESTED"
E_DSSE_DUPLICATE_PRINCIPAL = "E_DSSE_DUPLICATE_PRINCIPAL"
E_DSSE_JCS_CANONICAL_MISMATCH = "E_DSSE_JCS_CANONICAL_MISMATCH"
E_MESH_GOLDEN_VECTOR_DRIFT = "E_MESH_GOLDEN_VECTOR_DRIFT"
E_RELAY_FIRST_STALL = "E_RELAY_FIRST_STALL"
E_MESH_OFFLINE_EGRESS = "E_MESH_OFFLINE_EGRESS"
E_BAO_OUTBOARD_RATIO = "E_BAO_OUTBOARD_RATIO"
E_IBLT_SPEEDUP = "E_IBLT_SPEEDUP"
E_PERF_DSSE_MULTISIG = "E_PERF_DSSE_MULTISIG"
ERROR_CODES = frozenset(name for name in globals() if name.startswith("E_"))
__all__ = ["MeshError", "cli_main", "ERROR_CODES", *sorted(ERROR_CODES)]

class MeshError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)

def cli_main(argv: list[str] | None = None) -> int:
    import json, sys
    if (sys.argv[1:] if argv is None else argv) not in (["status"], ["--status"]):
        return 2
    from . import hw_dsse_multisig, pq_transport, storm_rsl, two_store_sync
    print(json.dumps({"transport": pq_transport.probe_transport_engines(),
                      "store": two_store_sync.probe_store_engines(),
                      "storm": storm_rsl.probe_storm_engines()}, sort_keys=True))
    return 0
