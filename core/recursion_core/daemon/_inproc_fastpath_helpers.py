"""Windowing and publication of deferred in-process stdout."""


def _tail_lines(data, total, live, aligned_start, max_bytes, max_lines):
    offset = total - len(data)
    if offset < 0:
        offset = 0
    start = total - max_bytes
    if start > offset:
        lo = start - offset
        aligned = data[lo - 1:lo] == b"\n"
    else:
        lo, aligned = 0, not offset or aligned_start
    if not aligned:
        lo = data.find(b"\n", lo) + 1 or len(data)
    hi = data.rfind(b"\n", lo) + 1 if live else len(data)
    if not max_lines > 0:
        return []
    if hi - lo <= 2048 or type(max_lines) is not int or max_lines >= hi - lo:
        parts = data[lo:hi].splitlines()
    else:
        # Short records usually fit in 2 KiB. Only the first part can be truncated.
        parts = data[hi - 2048:hi].splitlines()
        if len(parts) <= max_lines:
            return _long_tail(data, lo, hi, max_lines)
    return [line.decode("utf-8", "replace") for line in parts[-max_lines:]]


def _long_tail(data, lo, hi, max_lines):
    """Walk each delimiter backwards once, consuming CRLF as a single break."""
    lines = []
    lf, cr = data.rfind(b"\n", lo, hi), data.rfind(b"\r", lo, hi)
    while hi > lo and len(lines) < max_lines:
        if lf == hi - 1:
            hi = lf
            lf = data.rfind(b"\n", lo, hi)
        if hi > lo and cr == hi - 1:
            hi = cr
            cr = data.rfind(b"\r", lo, hi)
        start = max(lo, lf + 1, cr + 1)
        lines.append(data[start:hi].decode("utf-8", "replace"))
        hi = start
    lines.reverse()
    return lines


def _spill(buffer, writer, flusher):
    if writer._dir_ev is not None: writer._consume_dir_locked()  # may drop writer._lock; re-checked below
    run_dir = writer._run_dir_path
    spill = buffer.take_pending() if not writer._closed and run_dir is not None else b""
    if spill:
        try: flusher.enqueue(run_dir, spill)
        except BaseException:  # interrupted with the bytes in hand: never a complete tail without them
            flusher.record_failure(run_dir, retired=False)
            raise


def _publish_tail(writer, total, lines, pending):
    flusher, cache, run_id, run_dir = writer._stdout_flusher, writer._tail_cache, writer._run_id, writer._run_dir_path
    if pending and run_dir is None and flusher is not None:
        from recursion_core.daemon._in_process_launcher import _ensure_in_process_run_dir
        run_dir = _ensure_in_process_run_dir(writer._state_dir, run_id)
    if flusher is not None and run_dir is not None:
        try: flusher.finalize_run(run_dir, pending, cache=cache, run_id=run_id, total=total, lines=lines)
        except BaseException:
            if pending: flusher.record_failure(run_dir)
            if cache is not None and run_id: cache.invalidate(run_id)
            raise
        return
    if pending and flusher is not None:  # bytes with nowhere to land: drain() reports them lost
        flusher.record_failure(run_id or "<missing-run-dir>")
    if cache is not None and run_id:
        if pending: cache.invalidate(run_id)  # never a misleading complete=True tail
        elif total > 0: cache.put(run_id, total, lines)
