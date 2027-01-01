"""Account, commit and freeze the causal boundary of a RecordedSession."""

from recursion_core.workspace import _types as wt


def pre_bytes(additions, current):
    # Canonical paths need no JSON escapes. A new key also enters the path set.
    total = 0 if current else -2
    for path, sha in additions.items():
        total += 2 * len(path) + 7 + (4 if sha is None else 66)
    return total


def post_bytes(additions, current):
    total = 0 if current else -1
    for path, sha in additions.items():
        total += 4 if sha is None else 66
        if path in current:
            total -= 4 if current[path] is None else 66
        else:
            total += len(path) + 4
    return total


def covers_tree(count, reads, writes):
    if len(reads) + len(writes) < count:
        return False
    if len(reads) == count and None not in reads.values():
        return True
    present = sum(sha is not None for sha in reads.values())
    return present + sum(sha is not None and p not in reads for p, sha in writes.items()) == count


def freeze_boundary(session, post_view, snapshot, tree_digest, provenance_digest):
    reads, writes = session._read_pre, session._write_pre
    read_set, write_set = tuple(sorted(reads)), tuple(sorted(writes))
    post = {p: session._write_post[p] for p in write_set}
    listings = tuple(sorted(session._dir_listings.items()))
    provenance = session._evidence_provenance if session._partial_workspace else None
    count = session._total_workspace_files
    unchanged = writes == post
    full = provenance is None and covers_tree(count, reads, writes)
    if provenance is not None:
        def digest(values):
            return provenance_digest({**reads, **values}, session._content_blobs, listings, provenance=provenance)

        before = digest(writes)
        after = before if unchanged else digest(post)
    elif not full:
        paths = sorted(reads.keys() | writes.keys()) if reads and writes else read_set or write_set

        def digest_view(view):
            return tree_digest(((p, b) for p in paths if (b := view.lookup(p)) is not None), already_sorted=True)

        before = digest_view(session._t0_view)
        after = before if unchanged else digest_view(post_view)
    post_hash = session.pre_state_hash if unchanged else post_view.tree_digest()
    if full:
        # All later insertions and deletions are in the write set as well.
        before, after = session.pre_state_hash, post_hash
    return snapshot(session.pre_state_hash, post_hash, before, after,
                    session.pre_generation, post_view.generation, count, read_set, write_set,
                    reads.copy(), writes.copy(), post, session._content_blobs.copy(), listings)


def commit_mutation(session, view, step, before, after, *, content, ops=None):
    """Reserve and land a preview under the same lock as shutdown and ring eviction."""
    size = step.approx_bytes()
    is_patch = ops is not None
    if is_patch:
        deleted = [p for p, b in after if b is None]
        live = [p for p, b in after if b is not None]
        if live and session._partial_workspace and session._partial_dir_listings is not None:
            wt.check_partial_write_conflicts(live, session._partial_dir_listings, session._write_post, deleted, content)
        emptied_dirs = (wt.emptied_ancestor_dir_listings(session._t0_view, view, deleted, session._dir_listings,
                                                         live_paths=live)
                        if deleted and not session._partial_workspace else None)
    else:
        emptied_dirs = (wt.emptied_ancestor_dir_listings(session._t0_view, view, (step.path,), session._dir_listings)
                        if content is None and not session._partial_workspace else None)
    reads = {p: b.sha256 if b else None for p, b in before if p not in session._read_pre} if is_patch else None
    writes = {p: b.sha256 if b else None for p, b in before if p not in session._write_pre}
    post = {p: b.sha256 if b else None for p, b in after}
    blobs = tuple(b for group in (before, after) for _, b in group) if is_patch else (before[0][1], after[0][1])
    prev_ram, prev_pending = session._live_ram, session._pending_maps_ram
    with session._recorder._lock:
        session._reserve_projected_locked(extra_step_bytes=size, extra_blobs=blobs, add_read_pre=reads or None,
                                          add_write_pre=writes or None, add_write_post=post or None,
                                          add_dir_listings=emptied_dirs or None, track_evicted=True)
        try:
            if is_patch:
                result = ops.apply_patch(session.branch, content, expected_generation=view.generation)
            else:
                changes = {before[0][0]: content}
                result = session.branch.commit(changes, view.generation)
        except BaseException:
            evicted, session._last_evicted = session._last_evicted, ()
            session._live_ram, session._pending_maps_ram = prev_ram, prev_pending
            session._recorder._restore_active_ram(session._session_key, prev_ram, evicted)
            raise
        session._last_evicted = ()
        if is_patch:
            changes = {p: b.data if b else None for p, b in after}
        session._capture_head_locked(result.generation if is_patch else result, view.head, changes)
        if emptied_dirs:
            session._dir_listings.update(emptied_dirs)
        for path, blob in before:
            sha = session._store_blob_locked(blob)
            if is_patch:
                session._read_pre.setdefault(path, sha)
            session._write_pre.setdefault(path, sha)
        for path, blob in after:
            session._write_post[path] = session._store_blob_locked(blob)
        if is_patch and step.path:
            step = step._replace(pre_blob_sha256=session._write_pre[step.path], post_blob_sha256=session._write_post[step.path])
        session._commit_step_locked(step, step_bytes=size)
        return result
