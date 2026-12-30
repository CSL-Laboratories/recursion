"""Path, handle, ACL and LPAC helper contracts of recursion_core.win32, run in full on every host.

No case needs Windows and none is skipped: ``_api.py`` is loaded under its own name with ``ctypes.WinDLL``
replaced by the recorder ``Dll``, and the LPAC backend gets that recorder and one of ``os``: no DLL, process,
descriptor or file is opened. ``outcome`` makes a wrong exception a failed comparison, not an error.
"""
from __future__ import annotations

import ctypes
import importlib.util
import io
import ntpath
import sys
import threading
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.win32 import _lpac_pool_guards as guards
from recursion_core.win32 import fake, lock, lpac_pool, paths
from recursion_core.win32.tests.test_lpac_pool import RecordingBackend

USER, OTHER = "S-1-5-21-111-222-333-1001", "S-1-5-21-9-9-9-1002"
GOOD, OPEN = f"D:P(A;;FA;;;{USER})", "D:P(A;;FA;;;WD)"
LOCAL, WAIT = "C:\\Users\\u\\Local", 20
STATE, LOCK_FILE = LOCAL + "\\Recursion", LOCAL + "\\Recursion\\recursion-daemon.lock"


def outcome(call, *args, **kwargs):
    """The result, the code of a typed refusal, or the exception's name (any untyped OSError is ``OSError``)."""
    try:
        return call(*args, **kwargs)
    except paths.Win32Refused as exc:
        return "refused:" + exc.reason
    except guards.LpacRefused as exc:
        return "refused:" + exc.code
    except Exception as exc:  # noqa: BLE001  the name is what the case compares
        kinds = (paths.SharingViolation, FileNotFoundError, FileExistsError, OSError)
        return next((kind.__name__ for kind in kinds if isinstance(exc, kind)), type(exc).__name__)


def together(count, call):
    """``call(index)`` on ``count`` threads at once; the outcomes in index order."""
    with ThreadPoolExecutor(count) as pool:
        return [future.result(2 * WAIT) for future in [pool.submit(outcome, call, i) for i in range(count)]]


class Dll:
    """Every DLL in one: records each call, and answers 1 where no hook is set for the name."""

    def __init__(self):
        self.log, self.hooks, self.keep, self.error = [], {}, [], 0

    def __getattr__(self, name):
        def call(*args):
            self.log.append((name, getattr(args[0], "value", args[0]) if args else None))
            return self.hooks.get(name, lambda *_args: 1)(*args)

        setattr(self, name, call)
        return call

    def firsts(self, name):
        return [first for called, first in self.log if called == name]

    def fail(self, error):
        def hook(*_args):
            self.error = error
            return 0
        return hook

    def put(self, out, value):
        out._obj.value = value
        return 1

    def text(self, out, value):
        self.keep.append(ctypes.create_unicode_buffer(value))
        return self.put(out, ctypes.addressof(self.keep[-1]))


class PathContracts(unittest.TestCase):
    def refuses(self, given):
        self.assertEqual([], [p for p in given if outcome(paths.normalize_windows_path, p) != "refused:path_refused"])

    def test_a_path_is_normalized_lexically_and_only_once(self):
        long = "C:\\" + "\\".join(["d" * 240] * 150)
        for given, expected in (
            ("c:/Users//me/./x/", "C:\\Users\\me\\x"), ("z:\\", "Z:\\"), ("C:\\\\.\\", "C:\\"), (long, long),
            ("//?/d:/a/./b", "\\\\?\\D:\\a\\b"), ("\\\\?\\c:\\", "\\\\?\\C:\\"), ("\\\\?\\" + long, "\\\\?\\" + long),
            ("C:\\.git\\a b\\c.d", "C:\\.git\\a b\\c.d"),
        ):
            self.assertEqual([expected] * 2, [outcome(paths.normalize_windows_path, p) for p in (given, expected)])

    def test_a_path_that_windows_would_resolve_elsewhere_is_refused(self):
        self.refuses([None, b"C:\\a", 7, "", "a", "C", "C:", "C:a", "\\a", "1:\\a", "\u00e9:\\a", "::\\a", "C:\\..",
                      "C:\\a\\..\\b", "C:\\a \\b", "C:\\a.", "C:\\...", "C:\\a:s", "C:\\a::$DATA", "\\\\host\\share",
                      "//host/share", "\\\\.\\C:\\a", "\\\\.\\pipe\\p", "\\\\?\\UNC\\host\\s", "\\\\?\\unc\\host\\s",
                      "\\\\?\\\\\\host\\s", "\\\\?\\GLOBALROOT\\Device", "\\\\?\\C:a", "\\??\\C:\\a"])
        self.refuses(["C:\\a" + ch + "b" for ch in '<>"|?*\x00\x01\n\x1f\x7f'])

    def test_each_reserved_device_stem_is_refused_wherever_it_stands(self):
        stems = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        stems += [port + digit for port in ("COM", "LPT") for digit in "123456789\xb9\xb2\xb3"]
        names = [form for stem in stems for form in (stem, stem.lower(), stem + ".txt", stem + "  .tar.gz")]
        self.assertEqual([], [name for name in names if paths.is_device_name(name) is not True])
        self.refuses([path for name in names for path in (f"C:\\{name}\\x", f"\\\\?\\C:\\x\\{name}")])
        for name in ("COM", "COM0", "COM10", "LPT0", "CONSOLE", "NULL", "xCON", "a.CON", "CON-1", "CONIN", " CON", ""):
            self.assertIs(False, paths.is_device_name(name), name)

    def test_the_chain_and_the_split_name_the_same_components(self):
        for root in ("C:\\", "\\\\?\\D:\\"):
            for names in ([], ["a"], ["a", "b c", "d"]):
                path, prefixes = root + "\\".join(names), [root + "\\".join(names[:i]) for i in range(len(names) + 1)]
                self.assertEqual((root, names, prefixes), (*paths.split_root(path), paths.chain(path)))


class AclContracts(unittest.TestCase):
    def test_the_descriptor_is_protected_and_names_one_validated_sid(self):
        self.assertEqual(f"O:{USER}G:{USER}D:P(A;;FA;;;{USER})", outcome(paths.protected_sddl, USER))
        bad = ["", "S-1", "S-", "BA", "WD", USER + "\n", USER + ")(A;;FA;;;WD", " " + USER, USER + "-", "X" + USER]
        self.assertEqual([], [sid for sid in bad if outcome(paths.protected_sddl, sid) != "refused:sid_refused"])

    def test_only_one_protected_full_allow_for_the_user_is_user_only(self):
        ace = f"(A;;FA;;;{USER})"
        good = [GOOD, "D:PAI" + ace, "D:PARAI" + ace, f"O:{OTHER}G:{OTHER}{GOOD}", GOOD + "S:(ML;;NW;;;LW)",
                f"D:P(A;OICI;FA;;;{USER})", f"D:P(A;;0x1f01ff;;;{USER})", f"D:P(A;;0X001F01FF;;;{USER.lower()})"]
        self.assertEqual([], [sddl for sddl in good if outcome(paths.user_only_dacl, sddl, USER) is not True])
        bad = [None, "", "D:P", "D:" + ace, "D:AI" + ace, "D:PP" + ace, "D:P" + ace * 2, GOOD + "x", "S:P" + ace, OPEN]
        bad += [f"D:P({fields})" for fields in (
            f"D;;FA;;;{USER}", f"OA;;FA;;;{USER}", f"A;ID;FA;;;{USER}", f"A;OICIIO;FA;;;{USER}", f"A;OIC;FA;;;{USER}",
            f"A;;GA;;;{USER}", f"A;;FR;;;{USER}", f"A;;0x1f01fe;;;{USER}", f"A;;0x0000001f01ff;;;{USER}",
            f"A;;2032127;;;{USER}", f"A;;FA;;{USER}", f"A;;FA;;;{USER};", f"A;;FA;;;{OTHER}", "A;;FA;;;",
            f"A;;FA;)(;;{USER}")]
        self.assertEqual([], [sddl for sddl in bad if outcome(paths.user_only_dacl, sddl, USER) is not False])
        for sid in ("S-1-1-0", "S-1-5-11", "s-1-1-0", "LA"):  # everyone is not a user, and an alias is not a SID
            self.assertIs(False, paths.user_only_dacl(f"D:P(A;;FA;;;{sid})", sid), sid)


class Probing(fake.RecordingFake):
    """The fake with the real backend's ``probe_attributes`` and a hook that runs after each DACL write."""

    after_apply = staticmethod(lambda _obj: None)

    def probe_attributes(self, handle):
        obj, path = self._handles[handle]
        self.calls.append(("probe", path))
        return paths.Probe(obj.is_dir, obj.is_reparse, None, None)

    def apply_handle(self, handle, sddl):
        super().apply_handle(handle, sddl)
        self.after_apply(self._handles[handle][0])


def planted(path=STATE, **kwargs):
    api = Probing(USER, LOCAL)
    api.plant(path, **{"owner": USER, "dacl": GOOD, "is_dir": True, **kwargs})
    return api


class StateDirectoryContracts(unittest.TestCase):
    def test_a_bad_ancestor_or_state_directory_is_refused_with_no_write_and_no_handle_left(self):
        for path, field, value, reason in (
            ("C:\\Users", "is_reparse", True, "reparse_point"), (LOCAL, "is_reparse", True, "reparse_point"),
            (LOCAL, "is_dir", False, "path_refused"), (STATE, "is_reparse", True, "reparse_point"),
            (STATE, "is_dir", False, "path_refused"), (STATE, "owner", OTHER, "owner_mismatch"),
        ):
            with self.subTest(path=path, field=field):
                api = planted(path, **{"dacl": OPEN, field: value})
                self.assertEqual(("refused:" + reason, []), (outcome(paths.open_state_dir, api), api.open_handles()))
                self.assertEqual([], [c for c in api.calls if c[0] in ("create_dir", "apply_handle")])
        with mock.patch.object(paths, "os", types.SimpleNamespace(name="posix")):
            self.assertEqual("refused:platform_unsupported", outcome(paths.backend))

    def test_a_repair_is_reported_and_is_believed_only_when_it_reads_back(self):
        for dacl, repaired in ((GOOD, False), (OPEN, True)):
            api = planted(dacl=dacl)
            got = outcome(paths.open_state_dir_checked, api)
            self.assertEqual((STATE, (USER, repaired), [STATE]), (got[0], got[2:], api.open_handles()))
            self.assertTrue(paths.user_only_dacl(api.objects[STATE].dacl, USER))
            self.assertEqual({STATE}, {c[1] for c in api.calls if c[0] == "describe"})  # no security read above it
        for field, value, reason in (("owner", OTHER, "owner_mismatch"), ("is_reparse", True, "reparse_point"),
                                     ("dacl", OPEN, "dacl_refused")):
            with self.subTest(field=field):
                api = planted(dacl=OPEN)
                api.after_apply = lambda obj, f=field, v=value: setattr(obj, f, v)
                self.assertEqual(("refused:" + reason, []), (outcome(paths.open_state_dir, api), api.open_handles()))

    def test_threads_that_all_miss_the_directory_agree_on_the_one_that_is_created(self):
        count, first = 6, Probing(USER, LOCAL)
        missed = threading.Barrier(count, timeout=WAIT)

        class Racing(Probing):
            def create_dir(self, parent, name, sddl):
                missed.wait()  # no thread creates before every thread has seen the name missing
                return super().create_dir(parent, name, sddl)

        peers = [Racing(USER, LOCAL, tree=first.tree) for _ in range(count)]
        self.assertEqual([STATE] * count, together(count, lambda i: paths.ensure_state_dir(peers[i])))
        self.assertEqual(([[]] * count, 1), ([peer.open_handles() for peer in peers], sum(STATE in p for p in first.objects)))


class UserLockContracts(unittest.TestCase):
    def test_a_held_lock_is_verified_against_the_live_file(self):
        for field, value, expected in (
            ("links", 1, None), ("links", 2, "refused:lock_hard_linked"), ("local", False, "refused:volume_not_local"),
            ("is_dir", True, "refused:path_refused"), ("is_reparse", True, "refused:reparse_point"),
            ("owner", OTHER, "refused:owner_mismatch"), ("dacl", OPEN, None),
        ):
            with self.subTest(field=field, value=value):
                api = Probing(USER, LOCAL)
                held = lock.UserLock(api)
                self.assertIs(held, outcome(held.acquire))
                target = api.objects[LOCK_FILE]
                setattr(target, field, value)
                self.assertEqual((LOCK_FILE, STATE, USER, expected), (
                    held.path, held.state_path, held.owner, outcome(held.verify_held)))
                self.assertTrue(paths.user_only_dacl(target.dacl, USER), target.dacl)
                again = outcome(held.acquire_in_state_dir, api, *paths.open_state_dir(api))
                self.assertEqual(("refused:already_running", [LOCK_FILE]), (again, api.open_handles()))
                held.release()
                self.assertEqual(("refused:already_running", []), (outcome(held.verify_held), api.open_handles()))

    def test_each_contended_round_has_one_holder_and_the_lock_passes_on(self):
        count, rounds, tree, gate = 6, 12, {}, threading.Barrier(6, timeout=WAIT)
        peers = [Probing(USER, LOCAL, tree=tree) for _ in range(count)]

        def contend(index):
            taker, wins = lock.UserLock(peers[index]), []
            for _ in range(rounds):
                gate.wait()
                got = outcome(taker.acquire)
                gate.wait()  # the holder keeps it until every other thread has been refused
                wins.append(("held" if got is taker else str(got), str(outcome(taker.release))))
            return wins

        self.assertEqual([[("held", "None")] + [("refused:already_running", "None")] * (count - 1)] * rounds,
                         [sorted(taken) for taken in zip(*together(count, contend))])
        self.assertEqual([[]] * count, [peer.open_handles() for peer in peers])


class ApiContracts(unittest.TestCase):
    def setUp(self):
        self.dll, self.opens, self.status, self.unit = Dll(), [], 0, ctypes.sizeof(ctypes.c_wchar)
        for name, value in (("WinDLL", lambda *_a, **_k: self.dll), ("get_last_error", lambda: self.dll.error)):
            self.enterContext(mock.patch.object(ctypes, name, value, create=True))
        spec = importlib.util.spec_from_file_location("win32_api_contracts", Path(paths.__file__).with_name("_api.py"))
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.api = self.mod.Api()
        self.dll.hooks.update(
            NtCreateFile=self.on_open, RtlNtStatusToDosError=lambda _status: 5,
            ConvertStringSecurityDescriptorToSecurityDescriptorW=lambda _t, _r, sd, _n: self.dll.put(sd, 0x5D00))

    def native(self):  # the paths taken with real DLLs: per-thread buffers, UTF-16 names and the descriptor cache
        self.mod._NATIVE_WIN32_DLLS, self.mod._NATIVE_ADVAPI32, self.unit = True, True, 2

    def on_open(self, handle, access, attrs, *_rest):
        text = attrs._obj.ObjectName.contents
        raw = ctypes.string_at(text.Buffer, text.MaximumLength)
        name = raw[:text.Length].decode("utf-16-le" if self.unit == 2 else "utf-32-le")
        self.opens.append((attrs._obj.RootDirectory, name, access, raw[text.Length:]))
        handle._obj.value = 0x100 + len(self.opens)  # set on a failure too: only the status says if it is a handle
        return self.status

    def test_each_open_status_has_one_meaning_and_the_descriptor_is_freed(self):
        refused = "refused:path_refused"
        for name, extra, special in (("open_dir", (), {0xC0000034: None, 0xC000003A: None, 0xC0000103: refused}),
                                     ("create_dir", (GOOD,), {0xC0000035: "FileExistsError"}),
                                     ("open_lock", (GOOD,), {0xC00000BA: refused}), ("open_dir_attr", (), {0xC0000034: None})):
            for self.status in (0, 0x40000000, 0x80000005, 0xC0000022, 0xC0000034, 0xC0000035, 0xC00000BA, *special):
                with self.subTest(status=hex(self.status), call=name):
                    self.opens.clear()
                    self.dll.log.clear()
                    expected = special.get(self.status, 0x101 if self.status < 0x80000000 else "OSError")
                    self.assertEqual(expected, outcome(getattr(self.api, name), 5, "n", *extra))
                    self.assertEqual([0x5D00] * len(extra), self.dll.firsts("LocalFree"))
                    self.assertEqual(0x80 if name == "open_dir_attr" else 0x20080, self.opens[0][2])

    def test_no_sentinel_is_closed_and_a_lock_is_undone_exactly_once(self):
        for error, expected in ((2, "FileNotFoundError"), (3, "FileNotFoundError"), (5, "OSError")):
            for nothing in (None, 0, ctypes.c_void_p(-1).value):
                self.dll.error = error
                self.dll.hooks["CreateFileW"] = lambda *_a, got=nothing: got
                self.assertEqual((expected, None), (outcome(self.api.open_root, "C:\\"), self.api.release_handle(nothing)))
        self.assertEqual([], self.dll.firsts("CloseHandle"))
        held = self.api.lock(9)
        self.assertEqual([None, None], [outcome(self.api.release_handle, held) for _ in range(2)])
        self.assertEqual([held], self.dll.firsts("UnlockFileEx"))  # the number may name another object by now
        self.dll.log.clear()
        self.dll.hooks["LockFileEx"] = self.dll.fail(5)
        self.assertEqual(("OSError", [held + 1]), (outcome(self.api.lock, 9), self.dll.firsts("CloseHandle")))

    def test_a_long_final_path_grows_the_buffer_once_and_is_never_cut(self):
        def answer(_what, buf, size, *_flags):
            if len(self.text) + 1 > size or self.renamed:
                return max(size, len(self.text)) + 1
            buf.value = self.text
            return len(self.text)

        self.dll.hooks.update(GetFinalPathNameByHandleW=answer, GetLongPathNameW=answer)
        for length, self.renamed, calls in ((0, 0, 2), (20, 0, 2), (511, 0, 2), (512, 0, 4), (32000, 0, 4), (20, 1, 4)):
            with self.subTest(length=length, renamed=self.renamed):
                self.text = "p" * length
                self.dll.log.clear()
                found = self.api.final_path_dos(7), self.api.long_path_name("C:\\A~1")
                self.assertEqual(((None if self.renamed else self.text or None,) * 2, calls), (found, len(self.dll.log)))

    def test_a_bounded_read_returns_all_of_a_short_file_and_refuses_a_long_one(self):
        def read(_handle, buf, want, got, _overlapped):
            self.wants.append((want, len(buf)))
            chunk, self.data = self.data[:min(want, cap)], self.data[min(want, cap):]
            ctypes.memmove(buf, chunk, len(chunk))
            return self.dll.put(got, len(chunk))

        blob, big, whole, strict = bytes(range(256)) * 800, "refused:file_too_large", 1 << 20, {"strict_limit": True}
        for size, limit, cap, kwargs, expected, reads in (
            (10, 10, whole, {**strict, "regular_file": True}, blob[:10], 1), (50, 10, whole, {}, blob[:11], 1),
            (11, 10, whole, {**strict, "regular_file": True}, big, 1), (50, 10, whole, strict, big, 1),
            (50, 10, whole, {"regular_file": True}, blob[:11], 1), (50, 10, whole, {**strict, "hint_size": 11}, big, 0),
            (50, 10, whole, {**strict, "hint_size": 10}, big, 1), (50, 10, whole, {"hint_size": 10}, blob[:11], 1),
            (30, 1000, whole, {"hint_size": 30}, blob[:30], 1), (200, 1000, whole, {"hint_size": 3}, blob[:200], 3),
            (20, 1000, 7, {}, blob[:20], 4), (0, 10, whole, {}, b"", 1), (len(blob), 1 << 19, whole, {}, blob, 5),
        ):
            for self.mod._NATIVE_WIN32_DLLS in (False, True):
                with self.subTest(native=self.mod._NATIVE_WIN32_DLLS, size=size, limit=limit, cap=cap, **kwargs):
                    self.data, self.wants, self.dll.hooks["ReadFile"] = blob[:size], [], read
                    got = outcome(self.api.read_handle_bounded, 7, limit, **kwargs)
                    self.assertEqual((expected, reads), (got, len(self.wants)))
                    self.assertEqual([], [want for want in self.wants if want[0] > min(want[1], limit + 1)])
        self.dll.hooks["ReadFile"] = self.dll.fail(6)
        self.assertEqual(("OSError", 0), (outcome(self.api.read_handle_bounded, 7, 10), self.mod._TLS.read_depth))

    def test_a_native_name_is_exact_utf16_with_a_terminator_and_the_cache_stays_small(self):
        self.native()
        names = ["", "state", "run-a-much-longer-name", "run-x", "\u00e9\U0001f600", "z" * 254, "z" * 256, "z" * 32766]
        opened = [outcome(self.mod._nt_open, 5, name, 1, 1, 0) for name in names + names[:2]]
        self.assertEqual([(0, 0x101 + i) for i in range(10)], opened)
        self.assertEqual([(5, name, 1, b"\0\0") for name in names + names[:2]], self.opens)
        self.assertEqual(["refused:path_refused"] * 2, [outcome(self.api.open_dir, 5, n) for n in ("z" * 32767, "a\ud800")])
        cache, private = self.mod._UTF16_NAME_CACHE, [
            "run-1", "run_1", "tmpq", "flight-1", "0123456789AB", "x" * 65, "x01234567-89ab-cdef-0123-456789abcdef"]
        self.assertEqual([], [name for name in private if self.api.open_dir(5, name) and name in cache])
        self.assertTrue(all(self.api.open_dir(5, f"cold{i}") for i in range(80)))
        self.assertEqual((64, True), (len(cache), "state" in cache))

    def secure(self):
        """Handle ``h`` is owned by ``S-1-5-21-h``; the last byte of ``descriptors[h]`` is the trustee's number."""
        self.native()
        self.descriptors = {h: bytes([1, 0, 4, 0x80]) + bytes(15) + bytes([h]) for h in range(1, 71)}
        live = {}

        def query(handle, _info, buf, _size, length):
            ctypes.memmove(buf, self.descriptors[handle], 20)
            return self.dll.put(length, 20) - 1

        def get(handle, _kind, _info, owner, _group, _dacl, _sacl, sd):
            live[handle] = ctypes.create_string_buffer(self.descriptors[handle], 20)
            return self.dll.put(owner, handle) - self.dll.put(sd, ctypes.addressof(live[handle]))

        self.dll.hooks.update(
            NtQuerySecurityObject=query, GetSecurityInfo=get, GetSecurityDescriptorLength=lambda _sd: 20,
            ConvertSecurityDescriptorToStringSecurityDescriptorW=lambda sd, _r, _i, out, _n: self.dll.text(
                out, f"D:P(A;;FA;;;S-1-5-21-{ctypes.string_at(sd.value, 20)[19]})"),
            ConvertSidToStringSidW=lambda sid, out: self.dll.text(out, f"S-1-5-21-{sid.value}"))
        return self.api.read_security_cached

    def test_the_descriptor_cache_follows_the_live_descriptor_and_is_bounded(self):
        read = self.secure()
        self.assertEqual([("S-1-5-21-1", "D:P(A;;FA;;;S-1-5-21-1)")] * 2, [read(1), read(1)])
        self.descriptors[1] = self.descriptors[1][:-1] + b"\x63"
        self.assertEqual(("D:P(A;;FA;;;S-1-5-21-99)", [1, 1]), (read(1)[1], self.dll.firsts("GetSecurityInfo")))
        self.assertEqual([f"S-1-5-21-{h}" for h in range(2, 71)], [read(h)[0] for h in range(2, 71)])
        self.assertEqual(64, len(self.mod._SD_CACHE))
        self.descriptors[70] = bytes([1, 0, 4, 0]) + self.descriptors[70][4:]  # absolute: its bytes hold pointers
        self.dll.log.clear()
        self.assertEqual((read(70), [70] * 2, 6), (
            read(70), self.dll.firsts("GetSecurityInfo"), len(self.dll.firsts("LocalFree"))))

    def test_threads_never_see_each_others_names_handles_or_descriptors(self):
        read, count, rounds, gate = self.secure(), 6, 8, threading.Barrier(6, timeout=WAIT)
        expected, seen = [read(i + 1) for i in range(count)], [[] for _ in range(count)]

        def meet(fill):
            def hook(*args):
                gate.wait()  # every thread is inside the call before one writes, and again before one returns
                status = fill(*args)
                gate.wait()
                return status
            return hook

        def opened(handle, _access, attrs, *_rest):
            root, text = attrs._obj.RootDirectory, attrs._obj.ObjectName.contents
            seen[root - 1].append(ctypes.string_at(text.Buffer, text.Length).decode("utf-16-le"))
            return self.dll.put(handle, 0x1000 + root) - 1

        def volume(handle, _status, info, _size, _kind):
            info._obj.DeviceType, info._obj.Characteristics = 7, 0x10 * (handle % 2)
            return 0

        def work(i):
            return [(self.api.open_dir(i + 1, f"run-{i}-{turn}"), read(i + 1), self.api.local_volume(i + 1))
                    for turn in range(rounds)]

        self.dll.hooks.update(NtQuerySecurityObject=meet(self.dll.hooks["NtQuerySecurityObject"]),
                              NtCreateFile=meet(opened), NtQueryVolumeInformationFile=meet(volume))
        self.assertEqual([[(0x1001 + i, expected[i], i % 2 == 1)] * rounds for i in range(count)], together(count, work))
        self.assertEqual([[f"run-{i}-{turn}" for turn in range(rounds)] for i in range(count)], seen)


def fake_os(reply=b"{}\n", short=0):
    """The ``os`` names the LPAC backend uses, on descriptors from 11 up; ``path`` is Windows' on every host."""
    numbers, closed, sent, inherited = iter(range(11, 99)), [], [], []
    return types.SimpleNamespace(
        path=ntpath, environ={"SystemRoot": "C:\\Windows", "SECRET_TOKEN": "x"}, closed=closed, sent=sent,
        pipe=lambda: (next(numbers), next(numbers)), dup=lambda _fd: next(numbers), close=closed.append,
        write=lambda _fd, data: sent.append(data) or len(data) - short, fdopen=lambda _fd, _mode, closefd: io.BytesIO(reply),
        inherited=inherited, set_handle_inheritable=lambda *pair: inherited.append(pair))


class LpacBackendContracts(unittest.TestCase):
    def setUp(self):
        self.dll = dll = Dll()

        class Types:  # ctypes with the two names only Windows has
            get_last_error, WinError = staticmethod(lambda: dll.error), staticmethod(lambda code=0: OSError(5, hex(code)))
            __getattr__ = staticmethod(lambda name: getattr(ctypes, name))

        self.backend = guards.Win32LpacBackendBase(("C:\\w\\worker.exe", "a b"), native_loader=lambda: (Types(), *[dll] * 5))
        self.slot = lpac_pool.LpacSlot(0, "csl.slot.0.n", winsta_name="ws", slot_job=0x81)

    def use_os(self, **kwargs):
        return self.enterContext(mock.patch.object(guards, "os", fake_os(**kwargs)))

    def test_only_a_profile_this_pool_created_is_deleted_and_only_a_done_delete_is_forgotten(self):
        made = {"new": 0, "old": 0x800700B7 - (1 << 32), "bad": 0x80070005 - (1 << 32)}
        self.dll.hooks.update(
            CreateAppContainerProfile=lambda name, _d, _t, _c, _n, sid: self.dll.put(sid, 0x51) and made[name],
            DeriveAppContainerSidFromAppContainerName=lambda _name, sid: self.dll.put(sid, 0x52) - 1,
            ConvertSidToStringSidW=lambda sid, out: self.dll.put(out, f"S-1-15-2-{sid.value}"))
        self.assertEqual(["S-1-15-2-81", "S-1-15-2-82", "OSError"], [outcome(self.backend.create_profile, n) for n in made])
        self.assertEqual([0x51, 0x52], self.dll.firsts("FreeSid"))
        for status, left in ((0x80070005 - (1 << 32), {"new"}), (0x80070002 - (1 << 32), set())):
            self.dll.log.clear()
            self.dll.hooks["DeleteAppContainerProfile"] = lambda _name, got=status: got
            self.backend.close([], 0)
            self.assertEqual((["new"], left), (self.dll.firsts("DeleteAppContainerProfile"), self.backend._created_profiles))

    def launch(self):
        self.updates, self.started, sids = {}, [], {"S-1-15-2-9": 0x51, "S-1-15-3-1": 0x52}

        def update(_buf, _flags, key, value, size, *_rest):
            item = value._obj
            caps = [(item.caps[i].sid, item.caps[i].flags) for i in range(item.count)] if hasattr(item, "caps") else None
            self.updates[key] = (item.app, caps) if caps else (list(item) if hasattr(item, "__len__") else item.value, size)
            return 1

        def create(app, cmd, _pa, _ta, inherit, flags, env, cwd, startup, process):
            si, pi = startup._obj, process._obj
            self.started += [app, cmd.value, inherit, flags, env[:], cwd, si.desktop, si.flags, si.stdin, si.stdout, si.stderr]
            pi.process, pi.thread, pi.pid = 0x70, 0x71, 42
            return 1

        for name, hook in {
            "ConvertStringSidToSidW": lambda text, out: self.dll.put(out, sids[text]), "CreateProcessW": create,
            "UpdateProcThreadAttribute": update, "GetProcessTimes": lambda _p, made, *_rest: self.dll.put(made, 777),
            "InitializeProcThreadAttributeList": lambda buf, _n, _f, size: self.dll.put(size, 64) and buf is not None,
        }.items():
            self.dll.hooks.setdefault(name, hook)
        crt = types.SimpleNamespace(get_osfhandle=lambda fd: fd + 1000)
        given = {0x20009: ("S-1-15-2-9", ("S-1-15-3-1",)), 0x2000D: (0x80, 0x81), 0x20007: 1 << 56, 0x2000F: 1}
        with mock.patch.dict(sys.modules, {"msvcrt": crt}):
            return outcome(self.backend.launch, self.slot, given, 0x80404)

    def test_a_worker_inherits_two_pipe_ends_and_one_variable_and_nothing_else(self):
        fds = self.use_os()
        self.assertIsNone(self.launch())
        self.assertEqual({0x20009: (0x51, [(0x52, 4)]), 0x2000D: ([0x80, 0x81], 16), 0x20002: ([1011, 1014], 16),
                          0x20007: (1 << 56, 8), 0x2000F: (1, 4)}, self.updates)
        self.assertEqual(["C:\\w\\worker.exe", 'C:\\w\\worker.exe "a b"', True, 0x80404, "SystemRoot=C:\\Windows\0\0",
                          "C:\\w", "ws\\csl-desk", 0x100, 1011, 1014, 1014], self.started)
        self.assertEqual(([(1011, True), (1014, True)], [11, 14]), (fds.inherited, sorted(fds.closed)))
        self.assertEqual((0x70, 42, 777), (self.slot.worker_handle, self.slot.worker_pid, self.slot.worker_start_time))
        self.assertEqual(([0x51, 0x52], []), (sorted(self.dll.firsts("LocalFree")), self.dll.firsts("TerminateProcess")))
        for _ in range(2):  # the second call finds nothing left to close
            self.backend.terminate_job(self.slot)
        self.assertEqual(([11, 12, 13, 14], [0x70, 0x71, 0x81]), (sorted(fds.closed), sorted(self.dll.firsts("CloseHandle"))))

    def test_a_failed_launch_ends_the_process_and_closes_every_descriptor(self):
        for name, killed, closed in (("GetProcessTimes", [0x70], [0x70, 0x71]), ("CreateProcessW", [], [])):
            with self.subTest(name=name):
                fds, self.dll.hooks[name] = self.use_os(), self.dll.fail(5)
                self.dll.log.clear()
                self.assertEqual(("OSError", killed), (self.launch(), self.dll.firsts("TerminateProcess")))
                self.assertEqual((closed, [11, 12, 13, 14]), (sorted(self.dll.firsts("CloseHandle")), sorted(fds.closed)))
        for self.backend._argv in ((), ("w.exe",), ("\\w\\w.exe",), ("C:w.exe",), (b"C:\\w\\w.exe",)):
            self.assertEqual("refused:E_LPAC_PLATFORM", self.launch(), self.backend._argv)

    def test_a_dispatch_is_one_bounded_line_each_way_on_its_own_descriptors(self):
        self.backend._workers[0], full = (0x71, 1, 2), b'"' + b"r" * 65533 + b'"\n'
        for argv, kwargs, expected in (
            (("x", "\u00e9"), {"reply": b'{"ok": 1}\nrest'}, {"ok": 1}), (("x",), {"reply": full}, "r" * 65533),
            (("x",), {"reply": b'"r' + full[1:]}, None), (("x",), {"reply": b"{}"}, None), (("x",), {"short": 1}, None),
            (("x" * 65536,), {}, None), ((float("nan"),), {}, "ValueError"),
        ):
            with self.subTest(argv=str(argv)[:20], reply=str(kwargs)[:30]):
                fds, closed = self.use_os(**kwargs), [] if expected == "ValueError" else [11, 12]
                self.assertEqual((expected or "refused:E_LPAC_SLOT_QUARANTINED", closed), (
                    outcome(self.backend.dispatch, self.slot, argv), sorted(fds.closed)))
                self.assertIn(fds.sent, ([], [b'{"argv": ["x"]}\n'], [b'{"argv": ["x", "\\u00e9"]}\n']))


class Workers(RecordingBackend):
    """The shared recording backend, which refuses a slot used twice, with handles no two threads can both get."""

    def _handle(self):
        with self._lock:
            return super()._handle()


class LpacPoolContracts(unittest.TestCase):
    def test_contended_commands_never_share_a_slot_across_recycles(self):
        backend, workers, each = Workers(), 6, 12
        first, meet = threading.Semaphore(3), threading.Barrier(3, timeout=WAIT)
        backend.on_dispatch = lambda _slot: first.acquire(blocking=False) and meet.wait()  # three slots busy at once
        with mock.patch.object(lpac_pool, "SLOT_RECYCLE_AFTER", 5):
            pool = lpac_pool.LpacPool(backend, pool_size=3).provision()
            done = together(workers, lambda i: [pool.run_command((i, n), timeout=WAIT) for n in range(each)])
        self.assertEqual([list] * workers, [type(results) for results in done], done)
        self.assertEqual([(i, n) for i in range(workers) for n in range(each)], [r["argv"] for results in done for r in results])
        ran = [sum(result["slot"] == slot for results in done for result in results) for slot in range(3)]
        self.assertEqual((3, [count % 5 for count in ran]), (backend.peak, [slot.commands_run for slot in pool.slots]))
        self.assertEqual(3 + sum(count // 5 for count in ran), len(backend.launches))
        self.assertEqual({pool.slots[0].pool_job, *(slot.slot_job for slot in pool.slots)}, set(backend.jobs))
        pool.close()


if __name__ == "__main__":
    unittest.main()
