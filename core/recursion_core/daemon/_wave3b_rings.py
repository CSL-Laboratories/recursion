"""Attachment-identity teardown tracking and compaction for Wave3BRuntime rings."""

from __future__ import annotations

_COMPACT_FLOOR = 64


def ring_detached(att, bridge) -> bool:
    return (
        att is not None
        and getattr(att, "state", None) == bridge.DETACHED
        and getattr(att, "lease", None) is None
        and not getattr(att, "_closing", False)
        and not getattr(att, "_pins", None)
        and getattr(att, "_pending_close", None) is None
    )


def clear_host_binding(host, att, bridge, *, require_detached: bool = True) -> None:
    if host is None:
        return
    hlock = getattr(bridge, "_HOST_LOCK", None)
    if hlock is not None:
        with hlock:
            if getattr(host, "_ring_bridge", None) is att and (not require_detached or ring_detached(att, bridge)):
                host._ring_bridge = None
    elif getattr(host, "_ring_bridge", None) is att and (not require_detached or ring_detached(att, bridge)):
        host._ring_bridge = None


def drop_teardown_cbs(teardown_cbs: list, cbs) -> None:
    if len(cbs) == 1:
        target = cbs[0]
        for idx in range(len(teardown_cbs) - 1, -1, -1):
            if teardown_cbs[idx] is target:
                del teardown_cbs[idx]
                return
    elif cbs:
        drop_ids = {id(cb) for cb in cbs}
        teardown_cbs[:] = [cb for cb in teardown_cbs if id(cb) not in drop_ids]


def retire_entries(runtime, att_ids) -> list:
    retired = []
    drop_cbs = []
    ring_teardowns = runtime._ring_teardowns
    try:
        for att_id in att_ids:
            entry = ring_teardowns.get(att_id)
            if entry is None:
                continue
            cb, att, host, br = entry
            try:
                if not ring_detached(att, br):
                    continue
                clear_host_binding(host, att, br)
            except Exception:
                if runtime._closed or runtime._draining:
                    break
                continue
            if runtime._closed or runtime._draining:
                break
            if ring_teardowns.get(att_id) is not entry:
                continue
            ring_teardowns.pop(att_id, None)
            drop_cbs.append(cb)
            if runtime.rings.get(att.plugin_id) is att:
                runtime.rings.pop(att.plugin_id, None)
            retired.append(entry)
    finally:
        if drop_cbs:
            drop_teardown_cbs(runtime._teardown_cbs, drop_cbs)
    return retired


def retire_before_publish(runtime, cur, attachment, att_id: int, new_host=None) -> None:
    retired = []
    if cur is not None and cur is not attachment:
        retired.extend(retire_entries(runtime, (id(cur),)))
    old_same = runtime._ring_teardowns.pop(att_id, None)
    if old_same is not None:
        old_cb, old_att, old_host, old_br = old_same
        drop_teardown_cbs(runtime._teardown_cbs, (old_cb,))
        if old_host is not None and old_host is not new_host:
            try:
                clear_host_binding(old_host, old_att, old_br, require_detached=False)
            except Exception:
                pass
        retired.append(old_same)
    if (
        len(runtime._ring_teardowns) >= runtime._next_ring_compact
        or (runtime._ring_teardowns and runtime._ring_ops >= runtime._next_ring_compact)
    ):
        retired.extend(retire_entries(runtime, list(runtime._ring_teardowns)))
        runtime._ring_ops = 0
        runtime._next_ring_compact = max(_COMPACT_FLOOR, len(runtime._ring_teardowns) * 2)
    runtime._ring_ops += 1
    cur = None
    old_same = None
    retired.clear()
