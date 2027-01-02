E_MESH_PQ_DEGRADED, E_RELAY_FIRST_STALL, E_MESH_CHAR_CRDT_BANNED = "E_MESH_PQ_DEGRADED", "E_RELAY_FIRST_STALL", "E_MESH_CHAR_CRDT_BANNED"
E_MESH_STORE2_UNAVAILABLE, E_MESH_BANNED_CRYPTO, E_MESH_PCS_UNAVAILABLE = "E_MESH_STORE2_UNAVAILABLE", "E_MESH_BANNED_CRYPTO", "E_MESH_PCS_UNAVAILABLE"
E_STORM_MERGE_TREE_CONFLICT, E_RSL_FENCE_STALE, E_CACHE_POISON_REFUSED = "E_STORM_MERGE_TREE_CONFLICT", "E_RSL_FENCE_STALE", "E_CACHE_POISON_REFUSED"
E_MESH_OFFLINE_EGRESS, E_BAO_CHUNK_VERIFY, E_BAO_OUTBOARD_RATIO = "E_MESH_OFFLINE_EGRESS", "E_BAO_CHUNK_VERIFY", "E_BAO_OUTBOARD_RATIO"
E_IBLT_DECODE_POISON, E_IBLT_SPEEDUP, E_MULTISIG_THRESHOLD_UNMET = "E_IBLT_DECODE_POISON", "E_IBLT_SPEEDUP", "E_MULTISIG_THRESHOLD_UNMET"
E_MULTISIG_BANNED_THRESHOLD, E_MULTISIG_BACKEND_UNAVAILABLE, E_PERF_DSSE_MULTISIG = "E_MULTISIG_BANNED_THRESHOLD", "E_MULTISIG_BACKEND_UNAVAILABLE", "E_PERF_DSSE_MULTISIG"
E_DSSE_KEY_NOT_HW_ATTESTED, E_DSSE_DUPLICATE_PRINCIPAL = "E_DSSE_KEY_NOT_HW_ATTESTED", "E_DSSE_DUPLICATE_PRINCIPAL"
E_DSSE_JCS_CANONICAL_MISMATCH, E_MESH_GOLDEN_VECTOR_DRIFT = "E_DSSE_JCS_CANONICAL_MISMATCH", "E_MESH_GOLDEN_VECTOR_DRIFT"
ERROR_CODES = frozenset(name for name in globals() if name.startswith("E_"))
__all__ = ["MeshError", "cli_main", "ERROR_CODES", *sorted(ERROR_CODES)]

class MeshError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)

def _typed(value, kind, *, nonempty=False):
    if type(value) is not kind or (nonempty and not value): raise ValueError(f"invalid {kind.__name__}")
    return value

def _read_doc(path: str) -> dict:
    import contextlib, sys
    from recursion_core.control._integrity import loads  # Strict object_pairs_hook, parse_constant and parse_float.
    stdin = getattr(sys.stdin, "buffer", None) or sys.stdin
    if path == "-" and not hasattr(stdin, "read"): raise OSError("stdin unavailable")
    with contextlib.nullcontext(stdin) if path == "-" else open(path, "rb") as stream: raw = stream.read(1_048_577)
    if isinstance(raw, str): raw = raw.encode("utf-8")
    if len(raw) > 1_048_576: raise ValueError("input exceeds 1 MiB")
    return _typed(loads(raw.decode("utf-8")), dict)

def _bools(obj, *names):
    for name in _typed(obj, dict).keys() & set(names):
        _typed(obj[name], bool)
    return obj

def _transport(doc):
    from . import pq_transport as pq
    peer = _typed(doc["peer_id"], str, nonempty=True)
    sess = pq.PqTransportSession(peer, _typed(doc["expected_peer_key_hex"], str))
    status = pq.RosenpassStatus(**_bools(doc["rosenpass"], "active", "wireguard_pq"))
    quic = _bools(doc["quic"], "zero_rtt_requested", "zero_rtt_attempted")
    sess.complete_pq_handshake(status, pq.QuicHandshake(**quic))
    if doc.get("relay") is not None:
        path = pq.RelayPathOutcome(**_bools(doc["relay"], "waited_for_hole_punch", "direct_punch_ok"))
        sess.send_relay_first(bytes.fromhex(doc.get("payload_hex", "")), path, watchdog=status)
    return dict(ok=True, peer_id=sess.peer_id, state=sess.state.value, tunnel_open=sess.tunnel_open,
                active_path=sess.active_path, events=sess.plane_b_events)

def _sync(doc):
    from . import two_store_sync as store
    mgr = store.Store2ShardManager()
    key = mgr.shard_key(doc["project_id"], doc["doc_kind"])
    for m in _typed(doc.get("mutations", []), list):
        mgr.apply_mutation(*key, _typed(m["doc_path"], str), op_kind=_typed(m["op_kind"], str),
                           valid_time_ms=_typed(m["valid_time_ms"], int), record_time_ms=_typed(m["record_time_ms"], int),
                           payload=_typed(m["payload"], dict))
    shard = "/".join(key)
    out = dict(ok=True, shard=shard, mutations=len(mgr.shards.get(shard, [])), engines=store.probe_store_engines())
    if _typed(doc.get("sync", False), bool): out["synced_bytes"] = len(mgr.sync_shard(*key))
    if "local_keys" in doc or "peer_keys" in doc:
        rec = store.reconcile_inventories([bytes.fromhex(k) for k in _typed(doc["local_keys"], list)],
                                          [bytes.fromhex(k) for k in _typed(doc["peer_keys"], list)])
        out["reconcile"] = dict(method=rec.method, poison_detected=rec.poison_detected,
                                local_only=[k.hex() for k in rec.diff.local_only],
                                peer_only=[k.hex() for k in rec.diff.peer_only])
    return out

def _fence(doc):
    from . import storm_rsl as rsl
    ref, mtls = _typed(doc["ref_key"], str), _typed(doc["mtls_verified"], bool)
    entries = _typed(doc["entries"], list, nonempty=True)
    rev, fence = 0, rsl.RslRefFence(rsl.InMemoryEtcdCas(mtls_verified=mtls), ref_key=ref)
    for e in entries:
        entry = rsl.RslEntry(e["seq"], e["epoch"], bytes.fromhex(e["ref_name_hash_hex"]),
                             bytes.fromhex(e["target_oid_hex"]), bytes.fromhex(e["prev_digest_hex"]))
        rev, digest = fence.append_ref_update(ref, rev, entry, mtls_verified=mtls)
    return dict(ok=True, ref_key=ref, revision=rev, entries=len(fence.rsl_entries), head_digest_hex=digest.hex())

def _verify(doc):
    from . import hw_dsse_multisig as dsse
    policies = {}
    for p in _typed(doc["policies"], list):
        pins = tuple(dsse.PinnedHardwareKey.from_policy_dict(k) for k in _typed(p["pinned_keys"], list))
        key = _typed(p["policy_rsl_entry"], str)
        if key in policies: raise ValueError("duplicate policy_rsl_entry")
        policies[key] = dsse.PolicyRslRecord(key, p["m"], p["n"], tuple(_typed(p["principals"], list)), pins,
                                            signature_verified=_typed(p["signature_verified"], bool))
    enforce = _typed(doc.get("enforce_perf_budget", False), bool)
    r = dsse.verify_dsse_multisig(_typed(doc["envelope"], dict), policies, enforce_perf_budget=enforce)
    return dict(ok=True, policy_rsl_entry=r.policy_rsl_entry, m=r.m, n=r.n, pae_sha256_hex=r.pae_sha256_hex,
                verified_principals=list(r.verified_principals), verified_keyids=list(r.verified_keyids))

def _node_route(doc):
    from . import node_routing
    return node_routing.route_document(doc)

def cli_main(argv: list[str] | None = None) -> int:
    import json, sys
    args, rc = (sys.argv[1:] if argv is None else argv), 0
    commands = {"transport-probe": _transport, "sync-status": _sync, "check-fence": _fence, "verify-dsse": _verify,
                "node-route": _node_route}
    try:
        if args in (["status"], ["--status"]):
            from . import pq_transport, storm_rsl, two_store_sync
            out = dict(transport=pq_transport.probe_transport_engines(), store=two_store_sync.probe_store_engines(),
                       storm=storm_rsl.probe_storm_engines())
        elif len(args) == 2 and args[0] in commands: out = commands[args[0]](_read_doc(args[1]))
        else: return 2
    except MeshError as exc:
        rc, out = 1, dict(ok=False, code=exc.code, detail=exc.detail)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        rc, out = 2, dict(ok=False, code="E_MESH_CLI_USAGE", detail=str(exc))
    print(json.dumps(out, sort_keys=True))
    return rc
