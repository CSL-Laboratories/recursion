"""Contracts for the single-threaded child and its real POSIX entrypoint."""
from __future__ import annotations

import ast
import base64
import errno
import hashlib
import itertools
import json
import os
import struct
import sys
import tempfile
import threading
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest import mock

from recursion_core.hostos import preexec_seam as seam

LINUX = sys.platform.startswith("linux")
POSIX = os.name == "posix" and hasattr(os, "posix_spawn") and (LINUX or sys.platform == "darwin")
SPEC = seam.TrampolineSpec(sys.executable, (sys.executable, "-I", "-S", "-c", "pass"), {"KEEP": "1"})


def _run_filter(insns, arch, nr):
    """Execute the classic BPF subset used by the built-in filter."""
    pc = acc = 0
    while pc < len(insns):
        op, jt, jf, k = insns[pc]
        pc += 1
        if op == 0x20:
            acc = {0: nr, 4: arch}[k]
        elif op == 0x15:
            pc += jt if acc == k else jf
        elif op == 0x35:
            pc += jt if acc >= k else jf
        elif op == 0x06:
            return k
        else:
            raise AssertionError(f"unexpected BPF opcode {op:#x}")
    raise AssertionError("filter jumped past the last instruction")


class PreExecTests(unittest.TestCase):
    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(seam.PreExecError) as error:
            call(*args, **kwargs)
        self.assertEqual(error.exception.code, code)

    def read(self, data, **kwargs):
        with tempfile.TemporaryFile() as stream:
            stream.write(data)
            stream.seek(0)
            return seam.read_spec_from_fd(stream.fileno(), **kwargs)

    def test_env_injection_scrubbed(self):
        """AT-W30B-07. Scrub case variants and override the debug switch."""
        forbidden = {
            "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
            "PYTHONSTARTUP", "PYTHONPATH", "PYTHONINSPECT",
        }
        self.assertEqual(seam.FORBIDDEN_ENV_KEYS, forbidden)
        raw = {word: "x" for key in forbidden for word in (key, key.lower(), key.title())}
        raw.update({"PYTHON_DISABLE_REMOTE_DEBUG": "0", "Path": "safe", "TZ": "UTC"})
        clean = seam.scrub_env(raw)
        self.assertEqual(clean, {"PYTHON_DISABLE_REMOTE_DEBUG": "1", "Path": "safe", "TZ": "UTC"})
        self.assertIn("LD_PRELOAD", raw)
        for key in forbidden | {"PYTHON_DISABLE_REMOTE_DEBUG", "python_disable_remote_debug"}:
            with self.subTest(key=key):
                self.refused("E_PREEXEC_ENV_TAINT", seam.scrub_env, raw,
                             inject_forbidden_check={key: "0"})

    def test_invalid_env_entries(self):
        for name, value in [("", "ok"), ("a=b", "ok"), ("a\0", "ok"), ("k", "\0")]:
            with self.subTest(name=name):
                self.refused("E_PREEXEC_ENV_TAINT", seam.scrub_env, {name: value})

    def test_spec_exact_bound(self):
        wire = json.dumps(asdict(SPEC)).encode()
        self.assertEqual(self.read(wire), SPEC)
        self.assertEqual(self.read(wire.ljust(seam.SPEC_MAX_BYTES)), SPEC)
        self.refused("E_PREEXEC_SPEC_INVALID", self.read, wire, max_bytes=len(wire) - 1)
        self.refused("E_PREEXEC_SPEC_INVALID", self.read, wire.ljust(seam.SPEC_MAX_BYTES + 1),
                     max_bytes=seam.SPEC_MAX_BYTES * 2)

    def test_malformed_spec(self):
        for raw in (b"", b"null", b"[]", b"{", b"\xff", b'{"argv":1,"argv":2}', b"{}{}"):
            self.refused("E_PREEXEC_SPEC_INVALID", self.read, raw)
        for change in (
            {"target": "relative"},
            {"target": "bad\0name"},
            {"argv": []},
            {"argv": ["good", 4]},
            {"argv": "command"},
            {"env": ["KEY"]},
            {"env": {"KEY": False}},
            {"env": {"KEY": "bad\0value"}},
            {"keep_fds": [-1]},
            {"keep_fds": [False]},
            {"keep_fds": [2**32]},
            {"keep_fds": "012"},
            {"seccomp_bpf_b64": "QQ=="},
            {"seccomp_bpf_sha256": "0" * 64},
            {"unexpected": True},
        ):
            with self.subTest(change=change):
                self.refused("E_PREEXEC_SPEC_INVALID", self.read,
                             json.dumps(asdict(SPEC) | change).encode())

    def test_duplicate_valid_field_is_rejected(self):
        data = json.dumps(asdict(SPEC))
        self.refused("E_PREEXEC_SPEC_INVALID", self.read, ('{"env":{},' + data[1:]).encode())

    def test_fd_leak_closed(self):
        """AT-W30B-08. Each source survives every overlapping permutation."""
        orders = [(5, 3, 4), (2, 0, 1), (7, 7, 0, 1), ()]
        orders.extend(itertools.permutations(range(5)))
        for order in orders:
            with self.subTest(order=order):
                table = {i: f"descriptor-{i}" for i in range(8)}
                calls = []
                before = table.copy()

                def dup(src, dst):
                    calls.append((src, dst))
                    table[dst] = table[src]

                high, mapping = seam.pack_whitelisted_fds(order, dup2_fn=dup, close_fn=table.pop)
                unique = list(dict.fromkeys(order))
                self.assertEqual(high, len(unique) - 1)
                self.assertEqual(mapping, {src: n for n, src in enumerate(unique)})
                self.assertEqual(len(calls), len(unique) * 2)
                for src, dst in mapping.items():
                    self.assertEqual(table[dst], before[src])
                for _, temp in calls[:len(unique)]:
                    self.assertGreater(temp, max(max(order), len(order)))
                    self.assertNotIn(temp, table)

    def test_partial_pack_releases_temps(self):
        closed = []
        dup = mock.Mock(side_effect=[None, None, OSError(errno.EMFILE, "limit")])
        self.refused("E_PREEXEC_FD_SCRUB", seam.pack_whitelisted_fds, (2, 1, 0),
                     dup2_fn=dup, close_fn=closed.append)
        self.assertEqual(closed, [4, 5])

    def test_fast_close_range(self):
        call = mock.Mock(return_value=0)
        result = seam.scrub_fds_cloexec(4, platform_name="linux", syscall_fn=call, fd_dir="missing")
        self.assertEqual(result, [])
        call.assert_called_once_with(436, 4, 0xFFFFFFFF, 4)

    def test_linux_fallback_and_postcheck(self):
        for number in (errno.ENOSYS, errno.EINVAL):
            with self.subTest(number=number):
                flags = {1: 0, 3: 2, 4: 1}

                def control(fd, op, *values):
                    if fd not in flags:
                        raise OSError(errno.EBADF, "gone")
                    if values:
                        flags[fd] = values[0]
                    return flags[fd]

                call = mock.Mock(side_effect=OSError(number, "unavailable"))
                with mock.patch.object(os, "listdir", return_value=["1", "4", "5", "3", "x"]):
                    self.refused("E_PREEXEC_FD_LEAK", seam.verify_fds_cloexec, 3,
                                 platform_name="linux", fcntl_fn=control)
                    touched = seam.scrub_fds_cloexec(3, platform_name="linux", syscall_fn=call,
                                                    fcntl_fn=control)
                    self.assertEqual(touched, [3])
                    self.assertEqual(flags, {1: 0, 3: 3, 4: 1})
                    seam.verify_fds_cloexec(3, platform_name="linux", fcntl_fn=control)

    def test_permission_failure_does_not_fall_back(self):
        call = mock.Mock(side_effect=OSError(errno.EPERM, "denied"))
        with mock.patch.object(os, "listdir") as listing:
            self.refused("E_PREEXEC_FD_SCRUB", seam.scrub_fds_cloexec, 4,
                         platform_name="linux", syscall_fn=call)
            listing.assert_not_called()

    def test_darwin_table_scrub(self):
        changes = []

        def control(fd, op, *args):
            if fd % 2 == 0:
                raise OSError(errno.EBADF, "hole")
            if args:
                changes.append((fd, args[0]))
            return 0

        result = seam.scrub_fds_cloexec(3, platform_name="darwin", max_fd_fn=lambda: 9,
                                       fcntl_fn=control)
        self.assertEqual(result, [3, 5, 7])
        self.assertEqual(changes, [(3, 1), (5, 1), (7, 1)])

    def test_darwin_real_errors_fail_closed(self):
        call = mock.Mock(side_effect=OSError(errno.EIO, "io"))
        self.refused("E_PREEXEC_FD_SCRUB", seam.scrub_fds_cloexec, 3, platform_name="darwin",
                     fcntl_fn=call, max_fd_fn=lambda: 5)

    def test_multithreaded(self):
        stop = threading.Event()
        worker = threading.Thread(target=stop.wait)
        worker.start()
        try:
            self.refused("E_PREEXEC_THREADED", seam.assert_single_threaded)
        finally:
            stop.set()
            worker.join(5)

    def test_native_threads_seen_even_if_python_count_is_one(self):
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(threading, "active_count", return_value=1):
            with mock.patch.object(os, "listdir", return_value=["111", "112"]):
                self.refused("E_PREEXEC_THREADED", seam.assert_single_threaded)
            with mock.patch.object(os, "listdir", side_effect=PermissionError):
                self.refused("E_PREEXEC_THREADED", seam.assert_single_threaded)

    def test_prctl_sequence(self):
        call = mock.Mock(return_value=0)
        seam.apply_linux_prctl(prctl_fn=call)
        self.assertEqual(call.call_args_list, [mock.call(4, 0, 0, 0, 0), mock.call(38, 1, 0, 0, 0)])
        call = mock.Mock(return_value=-1)
        self.refused("E_PREEXEC_SECCOMP", seam.apply_linux_prctl, prctl_fn=call)
        self.assertEqual(call.call_count, 1)

    def test_bpf_digest_precedes_install(self):
        data = b"filter bytes"
        digest = hashlib.sha256(data).hexdigest()
        installer = mock.Mock(return_value=0)
        for wrong in ("", "0" * 64, digest.upper()):
            self.refused("E_PREEXEC_BPF_DIGEST", seam.verify_and_install_seccomp, data, wrong,
                         seccomp_fn=installer)
        installer.assert_not_called()
        seam.verify_and_install_seccomp(data, digest, seccomp_fn=installer)
        installer.assert_called_once_with(data)
        installer.return_value = -1
        self.refused("E_PREEXEC_SECCOMP", seam.verify_and_install_seccomp, data, digest,
                     seccomp_fn=installer)
        self.assertEqual(seam.DENIED_SECCOMP_SYSCALLS,
                         ("ptrace", "process_vm_readv", "process_vm_writev", "pidfd_getfd"))

    def test_builtin_filter_instructions(self):
        for name, arch, denied, getpid in (
            ("x86_64", 0xC000003E, (101, 310, 311, 438), 39),
            ("aarch64", 0xC00000B7, (117, 270, 271, 438), 172),
        ):
            with self.subTest(machine=name):
                insns = list(struct.iter_unpack("=HBBI", seam.build_default_seccomp_bpf(name)))
                expected = [
                    (0x20, 0, 0, 4), (0x15, 1, 0, arch), (6, 0, 0, 0x80000000),
                    (0x20, 0, 0, 0), (0x15, 4, 0, denied[0]), (0x15, 3, 0, denied[1]),
                    (0x15, 2, 0, denied[2]), (0x15, 1, 0, denied[3]),
                    (6, 0, 0, 0x7FFF0000), (6, 0, 0, 0x00050001),
                ]
                if name == "x86_64":
                    expected.insert(4, (0x35, 6, 0, 0x40000000))
                    expected.append((6, 0, 0, 0x80000000))
                self.assertEqual(insns, expected)
                for nr in denied:
                    self.assertEqual(_run_filter(insns, arch, nr), seam.SECCOMP_RET_ERRNO_EPERM, nr)
                self.assertEqual(_run_filter(insns, arch, getpid), seam.SECCOMP_RET_ALLOW)
                if name == "x86_64":
                    for nr in (0x40000000, 0x40000209, 0x4000021B, 0x4000021C, 0x400001B6):
                        self.assertEqual(_run_filter(insns, arch, nr), seam.SECCOMP_RET_KILL_PROCESS, nr)
                    self.assertEqual(_run_filter(insns, 0x40000003, 101), seam.SECCOMP_RET_KILL_PROCESS)
        self.refused("E_PREEXEC_SECCOMP", seam.build_default_seccomp_bpf, "unsupported")

    def test_seccomp_requires_64bit_userspace(self):
        with mock.patch.object(struct, "calcsize", return_value=4), \
                mock.patch.object(sys, "platform", "linux"), \
                mock.patch.object(os, "uname", create=True, return_value=mock.Mock(machine="x86_64")), \
                mock.patch.object(seam, "_syscall") as syscall:
            data = seam.build_default_seccomp_bpf("x86_64")
            for call, args in ((seam.build_default_seccomp_bpf, ()), (seam._install, (data,))):
                with self.subTest(call=call.__name__):
                    with self.assertRaises(seam.PreExecError) as error:
                        call(*args)
                    self.assertEqual(error.exception.args, ("E_PREEXEC_SECCOMP", "64-bit userspace required"))
            syscall.assert_not_called()

    def run_linux(self, spec, trace, expected=None):
        with tempfile.TemporaryFile() as stream:
            stream.write(json.dumps(asdict(spec)).encode())
            stream.seek(0)
            with mock.patch.object(sys, "platform", "linux"), mock.patch.object(seam, "assert_single_threaded"), \
                    mock.patch.object(os, "uname", create=True, return_value=mock.Mock(machine="x86_64")):
                seam.run_trampoline(
                    os.dup(stream.fileno()), prctl_fn=lambda *args: trace.append(args[0]),
                    pack_fn=lambda keep: (2, {}), scrub_fn=lambda fd: trace.append(("scrub", fd)),
                    check_fn=lambda fd: trace.append(("check", fd)),
                    seccomp_fn=lambda b: trace.append(("install", b)),
                    expected_bpf_sha256=expected,
                    execve_fn=lambda path, args, env: trace.append((path, env["PYTHON_DISABLE_REMOTE_DEBUG"])),
                )

    def test_scrub_and_check_before_filter(self):
        trace = []
        self.run_linux(SPEC, trace)
        prefix = [4, 38, ("scrub", 3), ("check", 3), ("install", seam.build_default_seccomp_bpf("x86_64"))]
        self.assertEqual(trace, prefix + [(SPEC.target, "1")])
        data = b"example"
        digest = hashlib.sha256(data).hexdigest()
        spec = replace(SPEC, seccomp_bpf_b64=base64.b64encode(data).decode(), seccomp_bpf_sha256=digest)
        for pin, blob in ((None, spec), ("0" * 64, spec), (digest, replace(spec, seccomp_bpf_b64="QQ==")),
                          (digest, SPEC)):
            trace.clear()
            self.refused("E_PREEXEC_BPF_DIGEST", self.run_linux, blob, trace, pin)
            self.assertEqual(trace, prefix)
        trace.clear()
        self.run_linux(spec, trace, digest)
        self.assertEqual(trace, prefix + [("install", data), (SPEC.target, "1")])

    @unittest.skipUnless(POSIX, "requires POSIX spawn")
    def test_spawn_inheritability_restored_even_on_error(self):
        with tempfile.TemporaryFile() as first, tempfile.TemporaryFile() as second:
            a, b = first.fileno(), second.fileno()
            os.set_inheritable(b, True)
            spec = replace(SPEC, keep_fds=(a, b, a))
            original = os.set_inheritable

            def inspect_spawn(*args, file_actions):
                self.assertTrue(os.get_inheritable(a))
                self.assertTrue(os.get_inheritable(b))
                self.assertTrue(all(src != dst for _, src, dst in file_actions))
                self.assertTrue(all(os.get_inheritable(src) for _, src, _ in file_actions))
                raise OSError("spawn failed")

            with mock.patch.object(os, "posix_spawn", side_effect=inspect_spawn) as spawn, \
                    mock.patch.object(os, "set_inheritable", wraps=original) as change:
                with self.assertRaisesRegex(OSError, "spawn failed"):
                    seam.spawn_via_trampoline(spec)
                spawn.assert_called_once()
                self.assertEqual(change.call_count, 4)
                spec_fd = change.call_args_list[1].args[0]
                self.assertNotIn(spec_fd, (a, b))
                self.assertEqual(change.call_args_list, [
                    mock.call(a, True), mock.call(spec_fd, True), mock.call(spec_fd, False), mock.call(a, False),
                ])
            self.assertFalse(os.get_inheritable(a))
            self.assertTrue(os.get_inheritable(b))

    def test_persistent_taint_never_executes(self):
        execute = mock.Mock()
        with tempfile.TemporaryFile() as stream:
            stream.write(json.dumps(asdict(SPEC)).encode())
            stream.seek(0)
            with mock.patch.object(seam, "assert_single_threaded"):
                self.refused("E_PREEXEC_ENV_TAINT", seam.run_trampoline, os.dup(stream.fileno()),
                             execve_fn=execute, inject_forbidden_check={"LD_PRELOAD": "unsafe"})
        execute.assert_not_called()

    @unittest.skipIf(POSIX, "unsupported platform only")
    def test_unsupported_spawn(self):
        self.refused("E_PREEXEC_PLATFORM", seam.spawn_via_trampoline, SPEC)

    @unittest.skipUnless(POSIX, "requires POSIX spawn")
    def test_invalid_spawn_rejected_in_parent(self):
        with mock.patch.object(os, "posix_spawn") as launch:
            self.refused("E_PREEXEC_SPEC_INVALID", seam.spawn_via_trampoline, replace(SPEC, argv=()))
            self.refused("E_PREEXEC_SPEC_INVALID", seam.spawn_via_trampoline,
                         replace(SPEC, keep_fds=(0, False)))
            self.refused("E_PREEXEC_SPEC_INVALID", seam.spawn_via_trampoline,
                         replace(SPEC, env={"BIG": "x" * seam.SPEC_MAX_BYTES}))
            launch.assert_not_called()

    @unittest.skipUnless(POSIX, "requires POSIX spawn")
    def test_live_payload_larger_than_pipe(self):
        # No individual argument approaches the Linux per-string exec limit.
        spec = replace(SPEC, env={"A": "a" * 70000, "B": "b" * 70000})
        pid = seam.spawn_via_trampoline(spec)
        self.assertEqual(os.waitpid(pid, 0), (pid, 0))

    @unittest.skipUnless(POSIX, "requires POSIX spawn")
    def test_live_posix_spawn(self):
        command = ("import os,sys;sys.exit(0 if os.getenv('KEEP')=='1' and "
                   "os.getenv('PYTHON_DISABLE_REMOTE_DEBUG')=='1' and not os.getenv('PYTHONPATH') else 7)")
        spec = replace(SPEC, argv=(*SPEC.argv[:-1], command), env={"KEEP": "1", "PYTHONPATH": "bad"})
        pid = seam.spawn_via_trampoline(spec)
        self.assertEqual(os.waitpid(pid, 0), (pid, 0))

    @unittest.skipUnless(LINUX, "requires Linux procfs")
    def test_live_fdinfo_and_exec(self):
        """Inspect a child after its descriptor sweep and after exec."""
        with tempfile.TemporaryFile() as extra:
            fd = extra.fileno()
            os.set_inheritable(fd, True)
            command = (
                "import os,sys; "
                "print(os.getpid(),flush=True); "
                "sys.stdin.readline()"
            )
            read, write = os.pipe()
            out, send = os.pipe()
            try:
                spec = replace(SPEC, argv=(*SPEC.argv[:-1], command), keep_fds=(read, send, 2))
                pid = seam.spawn_via_trampoline(spec)
                os.close(send)
                send = None
                try:
                    self.assertEqual(os.read(out, 64).strip(), str(pid).encode())
                    info = Path(f"/proc/{pid}/fdinfo")
                    self.assertEqual(set(os.listdir(info)), {"0", "1", "2"})
                    for entry in info.iterdir():
                        self.assertIn("flags:", entry.read_text())
                finally:
                    os.close(write)
                    write = None
                    self.assertEqual(os.waitpid(pid, 0), (pid, 0))
            finally:
                for item in (read, write, out, send):
                    if item is not None:
                        os.close(item)

    @unittest.skipUnless(LINUX, "requires Linux seccomp")
    def test_live_builtin_denies_ptrace(self):
        command = (
            "import ctypes, errno\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "result = libc.ptrace(0, 0, 0, 0)\n"
            "err = ctypes.get_errno()\n"
            "assert (result, err) == (-1, errno.EPERM), (result, err)\n"
        )
        spec = replace(SPEC, argv=(*SPEC.argv[:-1], command))
        self.assertIsNone(spec.seccomp_bpf_b64)
        pid = seam.spawn_via_trampoline(spec)
        self.assertEqual(os.waitpid(pid, 0), (pid, 0))

    @unittest.skipUnless(LINUX, "requires Linux seccomp")
    def test_real_filter_in_disposable_child(self):
        if getattr(os, "uname")().machine not in ("x86_64", "aarch64"):
            self.skipTest("unsupported syscall ABI")
        # A single BPF return instruction exercises installation in the child only.
        data = struct.pack("=HBBI", 6, 0, 0, 0x7FFF0000)
        spec = replace(SPEC, seccomp_bpf_b64=base64.b64encode(data).decode(),
                       seccomp_bpf_sha256=hashlib.sha256(data).hexdigest())
        pid = seam.spawn_via_trampoline(spec, expected_bpf_sha256=hashlib.sha256(data).hexdigest())
        self.assertEqual(os.waitpid(pid, 0), (pid, 0))

    def test_hostos_fork_ban(self):
        files = []
        for path in Path(seam.__file__).parent.rglob("*.py"):
            if "tests" in path.parts or path.name.startswith("test_"):
                continue
            files.append(path)
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, {"fork", "forkpty"}, path)
                if isinstance(node, ast.ImportFrom) and node.module == "os":
                    self.assertFalse({"fork", "forkpty"} & {a.name for a in node.names}, path)
                if isinstance(node, ast.keyword):
                    self.assertNotEqual(node.arg, "preexec_fn", path)
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in (
                    "get_context", "set_start_method",
                ):
                    self.assertNotIn("fork", [getattr(a, "value", None) for a in node.args], path)
        self.assertIn(Path(seam.__file__), files)


if __name__ == "__main__":
    unittest.main()
