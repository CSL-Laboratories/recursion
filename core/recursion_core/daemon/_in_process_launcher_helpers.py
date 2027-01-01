"""Windows run directory preparation and handoff to the in-process output writer."""

from . import _in_process_launcher as launcher


def start_async_dir_prep(writer):
    with writer._lock:
        if writer._closed or writer._open_attempted or writer._prep_started or writer._state_dir is None: return
        writer._prep_started = True
        dir_ev, tmp_ev = launcher.threading.Event(), launcher.threading.Event()
        writer._dir_ev, writer._tmp_ev = dir_ev, tmp_ev
        sd, rid, creator = writer._state_dir, writer._run_id, writer._dir_creator

    def _do_tmp(dh):
        with writer._lock:
            skip = writer._tmp_ev is not tmp_ev or not writer._keep_dir_handle
            if not skip: writer._tmp_busy = True
        if skip:
            tmp_ev.set()
            return
        tmp_h = orphan_tmp = orphan_dh = None
        try:
            try: tmp_h = launcher._win32_create_result_tmp(dh)
            except Exception: tmp_h = None  # noqa: BLE001
        finally:  # even on BaseException: _tmp_busy clears, a deferred dh is closed here, tmp_ev always fires
            with writer._lock:
                writer._tmp_busy = False
                if writer._dh_close_deferred:
                    writer._dh_close_deferred, orphan_tmp, orphan_dh = False, tmp_h, dh
                elif tmp_h is not None:
                    if writer._tmp_ev is tmp_ev and writer._keep_dir_handle: writer._tmp_handle = tmp_h
                    else: orphan_tmp = tmp_h
            tmp_ev.set()
            launcher._close_result_pair(orphan_dh, orphan_tmp)

    def _do():
        dh = pfd = rd = None
        fresh = owned = want_tmp = False
        try:
            try:
                res = creator(rid) if callable(creator) else None
                if res is None:
                    rd, fresh = launcher._ensure_in_process_run_dir_ex(sd, rid)
                else:
                    rd, fresh, dh = res
                if fresh and dh is not None and not writer._defer_disk_stdout:
                    try: pfd = launcher._win32_open_stdout_fd(dh)
                    except Exception: pfd = None  # noqa: BLE001
            except Exception: rd, fresh, dh, pfd = None, False, None, None  # noqa: BLE001
            with writer._lock:
                if writer._dir_ev is dir_ev:
                    writer._dir_res, owned = (rd, fresh, dh, pfd), True
                    want_tmp = fresh and dh is not None and writer._keep_dir_handle and not writer._closed
        finally:
            dir_ev.set()
            if not owned:  # superseded, or a BaseException before the hand-off: never leak dh or pfd
                try:
                    if pfd is not None:
                        with writer._lock:  # exclude fallback writes between the size check and unlink
                            os = launcher.os
                            try: empty = os.fstat(pfd).st_size == 0
                            except OSError: empty = False
                            finally: launcher._quietly(os.close, pfd)
                            if empty and writer._fd is None and rd is not None:
                                launcher._quietly(os.unlink, os.path.join(os.fspath(rd), 'stdout.jsonl'))
                finally:
                    if dh is not None: launcher._win32_close_handle(dh)
            if not want_tmp: tmp_ev.set()
        if want_tmp: _do_tmp(dh)  # single hop: already on a prep worker

    try: launcher._submit_dir_prep(_do)
    except BaseException:
        with writer._lock:
            if writer._dir_ev is dir_ev: writer._dir_ev = None
            if writer._tmp_ev is tmp_ev: writer._tmp_ev = None
            writer._prep_started = False
        raise


def consume_dir_locked(writer, ev):
    writer._lock.release()
    try: waited = ev.wait(5.0)
    finally: writer._lock.acquire()
    if writer._dir_ev is not ev: return None
    if not waited and writer._dir_res is None: writer._dir_ev = None; return None
    res, writer._dir_res, writer._dir_ev = writer._dir_res, None, None
    if res is None: return None
    if res[0] is not None: writer._run_dir_path = res[0]
    if res[2] is not None: writer._dir_handle = res[2]
    if res[3] is not None:
        if writer._closed:
            os = launcher.os
            launcher._quietly(os.close, res[3])
            if res[0] is not None: launcher._quietly(os.unlink, os.path.join(os.fspath(res[0]), 'stdout.jsonl'))
        elif writer._fd is None:
            writer._fd, writer._written, writer._open_attempted, writer._preopened_stdout = res[3], 0, True, True
    return res


def make_run_dir(owner, run_id):
    wapi = launcher._win32_api()
    with owner._runs_lock:
        if owner._closed: return None
        if owner._runs_handle is None:
            try: rr = launcher._verified_runs_root(owner._state)
            except (OSError, ValueError): return None
            if rr is None: return None
            if owner._cache_runs_handle:  # held runs/ never traverses a junctioned ancestor and cannot be swapped
                rh = launcher._fastpath()._win32_open_dir_no_reparse(rr, access=0x00100086, share=wapi.FILE_SHARE_NO_DELETE)
            else: rh = wapi._kernel32.CreateFileW(rr, 0x00100006, wapi.FILE_SHARE_ALL, None, 3, 0x02200000, None)
            if rh in (None, 0, wapi._INVALID): return None
            if owner._cache_runs_handle: owner._runs_handle, owner._runs_root = rh, rr
        else: rh, rr = owner._runs_handle, owner._runs_root
        try: _st, dh = wapi._nt_open(rh, run_id, 0x00100002, wapi.FILE_CREATE, wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT)
        finally:
            if not owner._cache_runs_handle: wapi._kernel32.CloseHandle(rh)
        return (launcher.Path(launcher.os.path.join(rr, run_id)), True, dh) if dh is not None else None
