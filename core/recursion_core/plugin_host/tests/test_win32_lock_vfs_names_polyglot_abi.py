"""Standalone hardening and differential parity tests for win32.lock, vfs.names, and polyglot_abi."""
from __future__ import annotations

import functools
import gc
import hashlib
import json
import os
import subprocess
import sys
import threading
import unittest
import weakref
from unittest import mock

from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.vfs import names as vfs_names
from recursion_core.win32 import lock as win32_lock
from recursion_core.win32.fake import RecordingFake
from recursion_core.win32.paths import Win32Refused, open_state_dir_checked

USER_SID = "S-1-5-21-1000-2000-3000-1001"


class _EvilStr(str):
    def __eq__(self, other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return hash("clock.read")


class _StrSub(str):
    pass


class _AnyElement:
    def __eq__(self, _other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return hash("clock.read")


class _WildcardContainer:
    def __contains__(self, _item: object) -> bool:
        return True

    def __len__(self) -> int:
        return 1


class _FrozensetSub(frozenset):
    pass


def _ref_canonical(name: object) -> str:
    if type(name) is not str:
        raise vfs_names.NameRefused("type", "bad")
    if name == "":
        raise vfs_names.NameRefused("empty", "bad")
    if len(name) > vfs_names.MAX_NAME_CHARS:
        raise vfs_names.NameRefused("length", "bad")
    if not name.isascii() or not name.isprintable():
        raise vfs_names.NameRefused("control", "bad")
    if name.startswith("\\\\") or (name.startswith("//") and not name.startswith("///")):
        raise vfs_names.NameRefused("unc", "bad")
    if "\\" in name:
        raise vfs_names.NameRefused("backslash", "bad")
    if not name.startswith("/"):
        raise vfs_names.NameRefused("relative", "bad")
    if name == vfs_names.ROOT:
        return name
    parts = name[1:].split("/")
    if len(parts) > vfs_names.MAX_DEPTH:
        raise vfs_names.NameRefused("depth", "bad")
    for part in parts:
        if part == "":
            raise vfs_names.NameRefused("empty_component", "bad")
        vfs_names.check_component(part, name)
    return name


def _ref_ancestors(name: str) -> tuple[str, ...]:
    name = _ref_canonical(name)
    if name == vfs_names.ROOT:
        return ()
    parts = name[1:].split("/")
    return tuple("/" + "/".join(parts[:idx]) for idx in range(1, len(parts)))


def _ref_case_index(entries: list[str]) -> dict[str, str]:
    seen: dict[str, str] = {}
    for entry in entries:
        entry = _ref_canonical(entry)
        for piece in _ref_ancestors(entry) + (entry,):
            key = piece.lower()
            other = seen.get(key)
            if other is not None and other != piece:
                raise vfs_names.NameRefused(
                    "case_conflict",
                    "%s and %s differ only in case" % (vfs_names._shown(other), vfs_names._shown(piece)),
                )
            seen[key] = piece
    return seen


class Win32LockHardeningTests(unittest.TestCase):
    def _make_fake(self) -> RecordingFake:
        return RecordingFake(USER_SID, r"C:\Local")

    @staticmethod
    def _run_traced(fn: object, tracer: object) -> None:
        sys.settrace(tracer)
        try:
            fn()
        finally:
            sys.settrace(None)

    def test_auto_release_rejects_non_bool_and_default_keeps_lifetime(self) -> None:
        fake = self._make_fake()
        for bad in (1, 0, "yes", None):
            with self.assertRaises(TypeError):
                win32_lock.UserLock(fake, auto_release=bad)  # type: ignore[arg-type]
        lock = win32_lock.UserLock(fake).acquire()
        self.assertEqual(len(fake.open_handles()), 1)
        del lock
        gc.collect()
        self.assertEqual(len(fake.open_handles()), 1)
        with self.assertRaises(Win32Refused) as ctx:
            win32_lock.UserLock(fake).acquire()
        self.assertEqual(ctx.exception.reason, "already_running")

    def test_auto_release_drops_handle_on_gc_allowing_reacquire(self) -> None:
        fake = self._make_fake()
        lock = win32_lock.UserLock(fake, auto_release=True).acquire()
        self.assertEqual(len(fake.open_handles()), 1)
        self.assertIsNotNone(lock.path)
        del lock
        gc.collect()
        self.assertEqual(fake.open_handles(), [])
        second = win32_lock.UserLock(fake, auto_release=True).acquire()
        try:
            self.assertEqual(len(fake.open_handles()), 1)
        finally:
            second.release()
        self.assertEqual(fake.open_handles(), [])

    def test_explicit_release_detaches_finalizer_and_clears_metadata(self) -> None:
        fake = self._make_fake()
        releases, orig_release = [], fake.release_handle
        with mock.patch.object(fake, "release_handle", side_effect=lambda h: (releases.append(h), orig_release(h))):
            lock = win32_lock.UserLock(fake, auto_release=True).acquire()
            self.assertIsNotNone(lock.path)
            self.assertEqual((lock.state_path is not None, lock.owner), (True, USER_SID))
            held_handle = lock._handle
            lock.release()
            self.assertEqual((lock.path, lock.state_path, lock.owner, lock.state_repaired), (None, None, None, False))
            del lock
            gc.collect()
        self.assertEqual((releases.count(held_handle), fake.open_handles()), (1, []))

    def test_concurrent_release_and_auto_release_under_threads(self) -> None:
        fake = self._make_fake()
        lock = win32_lock.UserLock(fake, auto_release=True).acquire()
        held_handle, releases, orig_release, rec_lock = lock._handle, [], fake.release_handle, threading.Lock()
        barrier, errors = threading.Barrier(8), []

        def _spy_release(handle: object) -> None:
            with rec_lock:
                releases.append(handle)
            orig_release(handle)

        def _worker() -> None:
            try:
                barrier.wait(timeout=5.0)
                lock.release()
            except BaseException as exc:
                errors.append(exc)

        with mock.patch.object(fake, "release_handle", side_effect=_spy_release):
            threads = [threading.Thread(target=_worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
            del lock
            gc.collect()
        self.assertEqual((errors, releases.count(held_handle), fake.open_handles()), ([], 1, []))

    def test_interrupt_before_acquire_in_state_dir_releases_folder_once(self) -> None:
        fake = self._make_fake()
        lock1 = win32_lock.UserLock(fake)
        with mock.patch.object(lock1, "_acquire_in_state_dir", side_effect=KeyboardInterrupt("boom")):
            with self.assertRaises(KeyboardInterrupt):
                lock1.acquire()
        self.assertEqual(fake.open_handles(), [])
        state, folder, _sid, repaired = open_state_dir_checked(fake)
        lock2 = win32_lock.UserLock(fake)
        with mock.patch.object(lock2, "_acquire_in_state_dir", side_effect=KeyboardInterrupt("boom")):
            with self.assertRaises(KeyboardInterrupt):
                lock2.acquire_in_state_dir(fake, state, folder, state_repaired=repaired)
        self.assertEqual(fake.open_handles(), [])

    def test_interrupt_during_finalize_setup_leaves_no_handle_or_metadata(self) -> None:
        fake = self._make_fake()
        lock = win32_lock.UserLock(fake, auto_release=True)
        with mock.patch.object(win32_lock.weakref, "finalize", side_effect=KeyboardInterrupt("boom")):
            with self.assertRaises(KeyboardInterrupt):
                lock.acquire()
        self.assertEqual(len(fake.open_handles()), 0)
        self.assertIsNone(lock._handle)
        self.assertIsNone(lock.path)
        self.assertIsNone(lock.state_path)
        self.assertIsNone(lock.owner)
        self.assertFalse(lock.state_repaired)

    def test_interrupted_finalizer_detach_on_release_releases_once(self) -> None:
        for do_retry in (True, False):
            fake = self._make_fake()
            lock = win32_lock.UserLock(fake, auto_release=True).acquire()
            held = lock._handle
            releases: list[object] = []
            orig_release = fake.release_handle
            unraisable: list[BaseException] = []
            orig_hook = sys.unraisablehook
            sys.unraisablehook = lambda args: unraisable.append(args.exc_value)
            try:
                with mock.patch.object(fake, "release_handle", side_effect=lambda h: (releases.append(h), orig_release(h))):
                    with mock.patch.object(weakref.finalize, "detach", side_effect=KeyboardInterrupt("boom")):
                        with self.assertRaises(KeyboardInterrupt):
                            lock.release()
                    if do_retry:
                        lock.release()
                    del lock
                    gc.collect()
                self.assertEqual(fake.open_handles(), [])
                self.assertEqual(releases.count(held), 1)
                self.assertEqual(unraisable, [])
            finally:
                sys.unraisablehook = orig_hook

    def test_rollback_detach_interrupt_still_releases_held_once(self) -> None:
        fake = self._make_fake()
        lock = win32_lock.UserLock(fake, auto_release=True)
        unraisable: list[BaseException] = []
        orig_hook = sys.unraisablehook
        sys.unraisablehook = lambda args: unraisable.append(args.exc_value)
        try:
            lock_file = win32_lock.__file__
            fired = [False]

            def _trace_after_fin(frame: object, event: str, _arg: object) -> object:
                if frame.f_code.co_filename != lock_file:
                    return None
                if event == "line" and frame.f_code.co_name == "_acquire_in_state_dir":
                    if frame.f_locals.get("finalizer") is not None and not fired[0]:
                        fired[0] = True
                        sys.settrace(None)
                        raise KeyboardInterrupt("after finalize")
                return _trace_after_fin

            with mock.patch.object(weakref.finalize, "detach", side_effect=KeyboardInterrupt("detach boom")):
                with self.assertRaises(KeyboardInterrupt):
                    self._run_traced(lock.acquire, _trace_after_fin)
            self.assertTrue(fired[0])
            self.assertEqual((fake.open_handles(), lock._handle, lock._real, lock.path), ([], None, None, None))
            del lock
            gc.collect()
            self.assertEqual((fake.open_handles(), unraisable), ([], []))
        finally:
            sys.unraisablehook = orig_hook

    def test_line_interrupts_during_acquire_and_release_never_leak(self) -> None:
        lock_file = win32_lock.__file__

        def _capture_lines(fn: object) -> list[tuple[str, int]]:
            seen: list[tuple[str, int]] = []

            def _cap(frame: object, event: str, _arg: object) -> object:
                if frame.f_code.co_filename != lock_file:
                    return None
                if event == "line":
                    seen.append((frame.f_code.co_name, frame.f_lineno))
                return _cap

            self._run_traced(fn, _cap)
            return seen

        def _interrupt_step(fn: object, target: int) -> None:
            idx = [0]

            def _tr(frame: object, event: str, _arg: object) -> object:
                if frame.f_code.co_filename != lock_file:
                    return None
                if event == "line":
                    cur = idx[0]
                    idx[0] += 1
                    if cur == target:
                        sys.settrace(None)
                        raise KeyboardInterrupt(f"step {cur}")
                return _tr

            self._run_traced(fn, _tr)

        for mode in ("acquire", "acquire_in_state_dir"):
            fake0 = self._make_fake()
            if mode == "acquire":
                lk0 = win32_lock.UserLock(fake0, auto_release=True)
                lines = _capture_lines(lk0.acquire)
                lk0.release()
                start = 0
            else:
                st0, fd0, _, rep0 = open_state_dir_checked(fake0)
                lk0 = win32_lock.UserLock(fake0, auto_release=True)
                lines = _capture_lines(lambda: lk0.acquire_in_state_dir(fake0, st0, fd0, state_repaired=rep0))
                lk0.release()
                start = 1
            for step in range(start, len(lines) - 1):
                fake = self._make_fake()
                if mode == "acquire":
                    lk = win32_lock.UserLock(fake, auto_release=True)
                    with self.assertRaises(KeyboardInterrupt):
                        _interrupt_step(lk.acquire, step)
                else:
                    st, fd, _, rep = open_state_dir_checked(fake)
                    lk = win32_lock.UserLock(fake, auto_release=True)
                    with self.assertRaises(KeyboardInterrupt):
                        _interrupt_step(lambda: lk.acquire_in_state_dir(fake, st, fd, state_repaired=rep), step)
                self.assertEqual(fake.open_handles(), [], f"leak {mode} step={step} {lines[step]}")
                self.assertIsNone(lk._handle)
                self.assertIsNone(lk._real)
                self.assertIsNone(lk.path)
                del lk
            gc.collect()

        fake_r0 = self._make_fake()
        lk_r0 = win32_lock.UserLock(fake_r0, auto_release=True).acquire()
        rel_lines = _capture_lines(lk_r0.release)
        for retry in (True, False):
            for step in range(len(rel_lines) - 1):
                fake = self._make_fake()
                lk = win32_lock.UserLock(fake, auto_release=True).acquire()
                held = lk._handle
                rels: list[object] = []
                orig = fake.release_handle
                with mock.patch.object(fake, "release_handle", side_effect=lambda h: (rels.append(h), orig(h))):
                    with self.assertRaises(KeyboardInterrupt):
                        _interrupt_step(lk.release, step)
                    if retry:
                        lk.release()
                    del lk
                    gc.collect()
                self.assertEqual(fake.open_handles(), [], f"rel leak retry={retry} step={step}")
                self.assertEqual(rels.count(held), 1, f"rel count retry={retry} step={step}")

    def test_return_event_clear_fields_and_pre_dispatch_interrupts(self) -> None:
        lock_file = win32_lock.__file__

        # 1. Return-event interrupt on _lock_opened still rolls back both held and opened handles.
        fake1 = self._make_fake()
        lock1 = win32_lock.UserLock(fake1, auto_release=True)
        fired1 = [False]

        def _trace_lock_ret(frame: object, event: str, _arg: object) -> object:
            if frame.f_code.co_filename != lock_file:
                return None
            if event == "return" and frame.f_code.co_name == "_lock_opened" and not fired1[0]:
                fired1[0] = True
                sys.settrace(None)
                raise KeyboardInterrupt("lock_opened return")
            return _trace_lock_ret

        with self.assertRaises(KeyboardInterrupt):
            self._run_traced(lock1.acquire, _trace_lock_ret)
        self.assertTrue(fired1[0])
        self.assertEqual((fake1.open_handles(), lock1._handle), ([], None))

        # 2. Interrupt inside _clear_fields during rollback still runs _rollback_acquire.
        fake2 = self._make_fake()
        lock2 = win32_lock.UserLock(fake2, auto_release=True)
        with (
            mock.patch.object(win32_lock, "_join", side_effect=RuntimeError("join boom")),
            mock.patch.object(lock2, "_clear_fields", side_effect=KeyboardInterrupt("clear boom")),
            self.assertRaises(KeyboardInterrupt),
        ):
            lock2.acquire()
        self.assertEqual(fake2.open_handles(), [])

        # 3. Every opcode in _release_once: pre/at-CALL preserves box[0], post-CALL clears box[0].
        import dis
        call_off = min(
            ins.offset for ins in dis.get_instructions(win32_lock._release_once) if ins.opname.startswith("CALL")
        )
        self.assertEqual(win32_lock._release_call_offset(), call_off)
        seen_ops: list[int] = []
        fake_ops = self._make_fake()
        lk_ops = win32_lock.UserLock(fake_ops, auto_release=True).acquire()

        def _cap_ops(frame: object, event: str, _arg: object) -> object:
            if frame.f_code is win32_lock._release_once.__code__:
                frame.f_trace_opcodes = True
                if event == "opcode":
                    seen_ops.append(frame.f_lasti)
            return _cap_ops

        # Arm opcode tracing across Python 3.12+ before recording every opcode offset.
        self._run_traced(lambda: win32_lock._release_once(fake_ops, [None]), _cap_ops)
        seen_ops.clear()
        self._run_traced(lk_ops.release, _cap_ops)
        self.assertIn(call_off, seen_ops)
        post_ops = [off for off in seen_ops if off > call_off]
        self.assertTrue(post_ops)
        for target_off in (call_off, post_ops[0], post_ops[-1]):
            for do_retry in (True, False):
                fake3 = self._make_fake()
                lock3 = win32_lock.UserLock(fake3, auto_release=True).acquire()
                held3, rels3, orig3, fired3 = lock3._handle, [], fake3.release_handle, [False]

                def _trace_op(frame: object, event: str, _arg: object) -> object:
                    if frame.f_code is win32_lock._release_once.__code__:
                        frame.f_trace_opcodes = True
                        if event == "opcode" and frame.f_lasti == target_off and not fired3[0]:
                            fired3[0] = True
                            sys.settrace(None)
                            raise KeyboardInterrupt(f"op {target_off}")
                    return _trace_op

                with mock.patch.object(fake3, "release_handle", side_effect=lambda h: (rels3.append(h), orig3(h))):
                    with self.assertRaises(KeyboardInterrupt):
                        self._run_traced(lock3.release, _trace_op)
                    self.assertTrue(fired3[0])
                    if target_off <= call_off:
                        self.assertEqual((lock3._handle, len(fake3.open_handles())), (held3, 1))
                    else:
                        self.assertEqual((lock3._handle, fake3.open_handles()), (None, []))
                    if do_retry:
                        lock3.release()
                    del lock3
                    gc.collect()
                self.assertEqual((fake3.open_handles(), rels3.count(held3)), ([], 1))

        # 4. Ordinary backend Exception in _release_once clears box[0] to prevent duplicate release.
        fake4 = self._make_fake()
        lock4 = win32_lock.UserLock(fake4, auto_release=True).acquire()
        held4, rels4, orig4 = lock4._handle, [], fake4.release_handle
        with mock.patch.object(fake4, "release_handle", side_effect=lambda h: (rels4.append(h), orig4(h), (_ for _ in ()).throw(OSError("err")))):
            with self.assertRaises(OSError):
                lock4.release()
            lock4.release()
            del lock4
            gc.collect()
        self.assertEqual((fake4.open_handles(), rels4.count(held4)), ([], 1))

        # 5. Pre-dispatch interrupt in _finalize_handle (at dispatch & inside _release_once) still releases.
        for target_kind in ("dispatch", "release_once"):
            fake5 = self._make_fake()
            lock5 = win32_lock.UserLock(fake5, auto_release=True).acquire()
            held5, rels5, orig5 = lock5._handle, [], fake5.release_handle
            fired5, unraisable5, seen_fin, orig_hook = [False], [], [0], sys.unraisablehook
            sys.unraisablehook = lambda args: unraisable5.append(args.exc_value)
            try:
                def _trace_fin(frame: object, event: str, _arg: object) -> object:
                    if frame.f_code.co_filename != lock_file:
                        return None
                    if target_kind == "dispatch" and event == "line" and frame.f_code.co_name == "_finalize_handle":
                        seen_fin[0] += 1
                        if seen_fin[0] == 3 and not fired5[0]:
                            fired5[0] = True
                            sys.settrace(None)
                            raise KeyboardInterrupt("fin dispatch")
                    elif (target_kind == "release_once" and event == "line"
                          and frame.f_code.co_name == "_release_once"
                          and frame.f_locals.get("release") is not None and not fired5[0]):
                        fired5[0] = True
                        sys.settrace(None)
                        raise KeyboardInterrupt("fin pre-dispatch")
                    return _trace_fin

                with mock.patch.object(fake5, "release_handle", side_effect=lambda h: (rels5.append(h), orig5(h))):
                    holder5 = [lock5]
                    del lock5
                    self._run_traced(lambda: (holder5.clear(), gc.collect()), _trace_fin)
            finally:
                sys.unraisablehook = orig_hook
            self.assertTrue(fired5[0], target_kind)
            self.assertEqual((fake5.open_handles(), rels5.count(held5)), ([], 1))

        # 6. functools.partial backend raising KeyboardInterrupt post-entry releases exactly once.
        fake6 = self._make_fake()
        lock6 = win32_lock.UserLock(fake6, auto_release=True).acquire()
        held6, rels6, orig6 = lock6._handle, [], fake6.release_handle

        def _partial_rel(_tag: str, handle: object) -> None:
            rels6.append(handle)
            orig6(handle)
            raise KeyboardInterrupt("partial post-entry")

        with mock.patch.object(fake6, "release_handle", functools.partial(_partial_rel, "p")):
            with self.assertRaises(KeyboardInterrupt):
                lock6.release()
            lock6.release()
            del lock6
            gc.collect()
        self.assertEqual((fake6.open_handles(), rels6.count(held6)), ([], 1))

        # 7. -X no_debug_ranges imports lock cleanly and clears box[0] on post-CALL interrupt.
        core_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(win32_lock.__file__))))
        probe = (
            "import gc, sys; sys.path.insert(0, sys.argv[1])\n"
            "from recursion_core.win32 import lock as wl\n"
            "from recursion_core.win32.fake import RecordingFake\n"
            "assert wl._RELEASE_CALL_OFFSET is None and 'dis' not in sys.modules and 'opcode' not in sys.modules\n"
            "code, fake, seen = wl._release_once.__code__, RecordingFake('S-1-5-21-1-2-3-1001', r'C:\\Local'), []\n"
            "lk = wl.UserLock(fake, auto_release=True).acquire()\n"
            "def cap(f, e, a):\n"
            "    if f.f_code is code:\n"
            "        f.f_trace_opcodes = True\n"
            "        if e == 'opcode': seen.append(f.f_lasti)\n"
            "    return cap\n"
            "sys.settrace(cap)\n"
            "try: wl._release_once(fake, [None])\n"
            "finally: sys.settrace(None)\n"
            "seen.clear(); sys.settrace(cap)\n"
            "try: lk.release()\n"
            "finally: sys.settrace(None)\n"
            "post_off = next(o for o in seen if o > wl._release_call_offset())\n"
            "lk2, fired = wl.UserLock(fake, auto_release=True).acquire(), [False]\n"
            "def tr(f, e, a):\n"
            "    if f.f_code is code:\n"
            "        f.f_trace_opcodes = True\n"
            "        if e == 'opcode' and f.f_lasti == post_off and not fired[0]:\n"
            "            fired[0] = True; sys.settrace(None); raise KeyboardInterrupt('post')\n"
            "    return tr\n"
            "sys.settrace(tr)\n"
            "try:\n"
            "    try: lk2.release()\n"
            "    except KeyboardInterrupt: pass\n"
            "finally: sys.settrace(None)\n"
            "assert fired[0] and lk2._handle is None and fake.open_handles() == []\n"
            "lk2.release(); del lk2; gc.collect()\n"
        )
        res = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "no_debug_ranges", "-X", "utf8", "-c", probe, core_dir],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


class VfsNamesDifferentialTests(unittest.TestCase):
    def test_canonical_and_ancestors_parity_across_edge_cases(self) -> None:
        samples: list[object] = [
            "/", "/a", "/a/b/c", "/A/b.txt/c d/e",
            "/" + "/".join(f"d{i}" for i in range(vfs_names.MAX_DEPTH)),
            "/" + "/".join(f"d{i}" for i in range(vfs_names.MAX_DEPTH + 1)),
            "/" + "a" * vfs_names.MAX_COMPONENT_CHARS,
            "/" + "a" * (vfs_names.MAX_COMPONENT_CHARS + 1),
            "/" + ("a" * 200 + "/") * 21 + "z",
            "", 123, _EvilStr("/a"), "relative/path", "C:/drive",
            "//server/share", "///triple/slash", "\\\\server\\share",
            "/a\\b", "/a//b", "/a/", "/.", "/..", "/a/./b", "/a/../b",
            "/../a:b", "/a:b/..", "/CON/a<b", "/a<b/CON", "/a./b:c",
            "/a::stream/..", "/a:stream", "/a::stream",
            "/a|b", "/a?b", "/a*b", "/a\"b", "/a>b",
            "/a\x00b", "/a\x7fb", "/a\tb", "/cafe\u00e9",
            "/CON", "/con", "/PRN", "/AUX", "/NUL",
            "/COM1", "/COM9", "/LPT1", "/LPT9",
            "/CONIN$", "/CONOUT$", "/conout$",
            "/CON.txt", "/CON .txt", "/CON   ",
            "/COM0", "/COM10", "/LPT0", "/LPT10",
            "/CONOUT", "/CONOUT$$", "/mycon",
            "/lead space/file.txt", "/trail ", "/trail.", "/a.b.", "/a.b ",
        ]
        for sample in samples:
            ref_code = None
            try:
                ref_val = _ref_canonical(sample)
            except vfs_names.NameRefused as exc:
                ref_val = None
                ref_code = exc.code

            got_code = None
            try:
                got_val = vfs_names.canonical(sample)
            except vfs_names.NameRefused as exc:
                got_val = None
                got_code = exc.code

            self.assertEqual((got_val, got_code), (ref_val, ref_code), f"mismatch on {sample!r}")
            if got_code is None and isinstance(sample, str):
                self.assertEqual(vfs_names.ancestors(sample), _ref_ancestors(sample))

    def test_case_index_parity_on_shared_wide_and_conflicting_trees(self) -> None:
        valid_sets = [
            ["/"],
            ["/", "/"],
            ["/a/b/c", "/a/b/d", "/a/b/c"],
            ["/a/b/c/d", "/a/b/e", "/x/y/z", "/x/y/w"],
            ["/Dir/Sub/f1.txt", "/Dir/Sub/f2.txt", "/Dir/Other/f3.txt"],
        ]
        for batch in valid_sets:
            self.assertEqual(vfs_names._case_index(batch), _ref_case_index(batch))
            vfs_names.check_case_unique(batch)

        conflict_sets = [
            ["/a", "/A"],
            ["/a/b", "/a/B"],
            ["/A/b/c", "/a/B/d"],
            ["/Dir/Sub/f1", "/Dir/Sub/f2", "/dir/other/f3"],
            ["/a/B/c", "/a/b"],
            ["/a/b", "/a/B/c"],
        ]
        for batch in conflict_sets:
            with self.assertRaises(vfs_names.NameRefused) as ref_ctx:
                _ref_case_index(batch)
            with self.assertRaises(vfs_names.NameRefused) as got_ctx:
                vfs_names.check_case_unique(batch)
            self.assertEqual(got_ctx.exception.code, ref_ctx.exception.code)
            self.assertEqual(got_ctx.exception.detail, ref_ctx.exception.detail)


class PolyglotAbiHardeningTests(unittest.TestCase):
    def test_forged_declaration_invariants_refused_by_encode_and_admit(self) -> None:
        grant = abi.HostGrant(capabilities=frozenset({"clock.read"}), failures=frozenset({"io_error"}))
        too_many = frozenset(f"a{i}" for i in range(abi.MAX_NAMES + 1))
        for attr, forged_val, expected_code in (
            ("needs", frozenset({"host.approve"}), "reserved_capability"),
            ("needs", frozenset({"host"}), "reserved_capability"),
            ("needs", frozenset({"approved"}), "reserved_capability"),
            ("needs", too_many, "bad_name"),
            ("needs", frozenset({"BAD!"}), "bad_name"),
            ("needs", frozenset({_EvilStr("clock.read")}), "bad_name"),
            ("needs", {"clock.read"}, "bad_declaration"),
            ("needs", ["clock.read"], "bad_declaration"),
            ("needs", _FrozensetSub({"clock.read"}), "bad_declaration"),
            ("needs", None, "bad_declaration"),
            ("fails", too_many, "bad_name"),
            ("fails", frozenset({"BAD!"}), "bad_name"),
            ("fails", frozenset({_EvilStr("io_error")}), "bad_name"),
            ("fails", ["io_error"], "bad_declaration"),
        ):
            decl = abi.Declaration()
            object.__setattr__(decl, attr, forged_val)
            with self.assertRaises(abi.Refused) as enc_ctx:
                abi.encode_declaration(decl)
            self.assertEqual(enc_ctx.exception.code, expected_code)
            with self.assertRaises(abi.Refused) as adm_ctx:
                abi.admit(decl, grant)
            self.assertEqual(adm_ctx.exception.code, expected_code)

    def test_forged_grant_and_admission_invariants_refused(self) -> None:
        decl = abi.Declaration(needs=("clock.read",), fails=("io_error",))
        too_many = frozenset(f"a{i}" for i in range(abi.MAX_NAMES + 1))
        for field, bad_val, expected_code in (
            ("capabilities", frozenset({"host.approve"}), "reserved_in_grant"),
            ("capabilities", too_many, "bad_name"),
            ("capabilities", frozenset({"BAD!"}), "bad_name"),
            ("capabilities", frozenset({_EvilStr("clock.read")}), "bad_name"),
            ("capabilities", {"clock.read"}, "bad_value"),
            ("capabilities", _FrozensetSub({"clock.read"}), "bad_value"),
            ("capabilities", None, "bad_value"),
            ("failures", too_many, "bad_name"),
            ("failures", frozenset({"BAD!"}), "bad_name"),
            ("failures", ["io_error"], "bad_value"),
        ):
            grant = abi.HostGrant(capabilities=("clock.read",), failures=("io_error",))
            object.__setattr__(grant, field, bad_val)
            with self.assertRaises(abi.Refused) as ctx:
                abi.admit(decl, grant)
            self.assertEqual(ctx.exception.code, expected_code)

        adm = abi.Admission(capabilities=("clock.read",), failures=("io_error",))
        for bad_container in (_WildcardContainer(), {"clock.read"}, _FrozensetSub({"clock.read"})):
            object.__setattr__(adm, "capabilities", bad_container)
            with self.assertRaises(abi.Refused) as ctx:
                adm.check_use("clock.read")
            self.assertEqual(ctx.exception.code, "bad_value")
            object.__setattr__(adm, "failures", bad_container)
            with self.assertRaises(abi.Refused) as ctx:
                adm.check_failure("io_error")
            self.assertEqual(ctx.exception.code, "bad_value")

        for bad_caps, expected_code in (
            (frozenset({_StrSub("clock.read")}), "bad_name"),
            (frozenset({_AnyElement()}), "bad_name"),
            (frozenset({"BAD!"}), "bad_name"),
            (frozenset({"clock.read", "host.approve"}), "reserved_capability"),
            (too_many, "bad_name"),
        ):
            adm_cap = abi.Admission()
            object.__setattr__(adm_cap, "capabilities", bad_caps)
            with self.assertRaises(abi.Refused) as ctx:
                adm_cap.check_use("clock.read")
            self.assertEqual(ctx.exception.code, expected_code)

        for bad_fails in (frozenset({_StrSub("io_error")}), frozenset({_AnyElement()}), frozenset({"BAD!"}), too_many):
            adm_fail = abi.Admission()
            object.__setattr__(adm_fail, "failures", bad_fails)
            with self.assertRaises(abi.Refused) as ctx:
                adm_fail.check_failure("io_error")
            self.assertEqual(ctx.exception.code, "bad_name")

    def test_deleted_dataclass_fields_refused_everywhere(self) -> None:
        empty_decl = abi.Declaration()
        empty_grant = abi.HostGrant()

        for attr in ("needs", "fails"):
            decl = abi.Declaration(needs=("clock.read",), fails=("io_error",))
            object.__delattr__(decl, attr)
            with self.assertRaises(abi.Refused) as enc_ctx:
                abi.encode_declaration(decl)
            self.assertEqual(enc_ctx.exception.code, "bad_declaration")
            with self.assertRaises(abi.Refused) as adm_ctx:
                abi.admit(decl, empty_grant)
            self.assertEqual(adm_ctx.exception.code, "bad_declaration")

        for attr in ("capabilities", "failures"):
            grant = abi.HostGrant(capabilities=("clock.read",), failures=("io_error",))
            object.__delattr__(grant, attr)
            with self.assertRaises(abi.Refused) as ctx:
                abi.admit(empty_decl, grant)
            self.assertEqual(ctx.exception.code, "bad_value")

        adm_cap = abi.Admission(capabilities=("clock.read",), failures=("io_error",))
        object.__delattr__(adm_cap, "capabilities")
        with self.assertRaises(abi.Refused) as ctx:
            adm_cap.check_use("clock.read")
        self.assertEqual(ctx.exception.code, "bad_value")

        adm_fail = abi.Admission(capabilities=("clock.read",), failures=("io_error",))
        object.__delattr__(adm_fail, "failures")
        with self.assertRaises(abi.Refused) as ctx:
            adm_fail.check_failure("io_error")
        self.assertEqual(ctx.exception.code, "bad_value")

    def test_encode_declaration_matches_json_dumps_byte_for_byte(self) -> None:
        for decl in (
            abi.Declaration(),
            abi.Declaration(needs=("clock.read",)),
            abi.Declaration(fails=("io_error",)),
            abi.Declaration(needs=("z.cap", "a.cap", "m.cap"), fails=("err.b", "err.a")),
            abi.VECTOR_DECLARATION,
        ):
            expected = json.dumps(
                {"contract": abi.CONTRACT, "needs": sorted(decl.needs), "fails": sorted(decl.fails)},
                separators=(",", ":"), sort_keys=True, ensure_ascii=True,
            ).encode("ascii")
            self.assertEqual(abi.encode_declaration(decl), expected)
            self.assertEqual(abi.parse_declaration(expected), decl)

    def test_ring_take_failure_keeps_write_seq_unmutated_and_vector_intact(self) -> None:
        buf = bytearray(abi.queue_bytes(32, 4))
        producer = abi.Ring(buf, epoch=7, cap=32, slots=4, create=True)
        consumer = abi.Ring(buf, epoch=7, cap=32, slots=4)
        try:
            with self.assertRaises(abi.Refused) as ctx:
                consumer.take(1)
            self.assertEqual((ctx.exception.code, consumer.write_seq, consumer.read_seq), ("bad_cursor", 0, 0))
        finally:
            producer.release()
            consumer.release()
        self.assertEqual(
            hashlib.sha256(abi.vector_image()).hexdigest(),
            "2b716d952ca5f557248969e24af46b9d3f44f42032f1ac8bb2bbf80fba074e26",
        )

    def test_host_layout_cached_identity_and_thread_safety(self) -> None:
        self.assertIs(abi.host_layout(), abi.host_layout())
        with mock.patch.object(abi, "_HOST_LAYOUT_CACHE", None):
            barrier, results, rec_lock, errors = threading.Barrier(8), [], threading.Lock(), []

            def _worker() -> None:
                try:
                    barrier.wait(timeout=5.0)
                    got = abi.host_layout()
                    with rec_lock:
                        results.append(got)
                except BaseException as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
            self.assertEqual((errors, len(results), len(results[0])), ([], 8, 14))
            for item in results[1:]:
                self.assertIs(item, results[0])
            self.assertIs(abi.host_layout(), results[0])


if __name__ == "__main__":
    unittest.main()
