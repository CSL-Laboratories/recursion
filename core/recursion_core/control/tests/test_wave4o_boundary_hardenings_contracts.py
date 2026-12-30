"""Contracts for five boundary fixes. Each class fails on the code before its fix.

1. ``eval.flywheel`` admits a value by the identity of its type, so a metaclass that answers ``==`` gains nothing.
2. A lazy Wave 3B boot never uses a ``_native_dispatch`` module whose body is still running in another thread.
3. The loopback accept loop pauses when ``accept()`` finds no free socket, and ``close()`` ends the pause.
4. The git config reader ends a line where git does, so a continued value cannot open a ``[user]`` section.
5. ``owned_paths`` refuses a NUL in any root with ``InstallRefused``.

Nothing here depends on the operating system, so nothing is skipped.
"""

from __future__ import annotations

import ast
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.daemon import _local_transport as transport
from recursion_core.daemon import _local_transport_helpers as transport_helpers
from recursion_core.daemon import _runtime_wave3b as wave
from recursion_core.daemon_install import layout
from recursion_core.daemon_install.errors import InstallRefused
from recursion_core.setup import observe

CORE = Path(__file__).resolve().parents[3]
with mock.patch.object(sys, "path", [str(CORE.parent), *sys.path]):
    from eval.flywheel import stage_controller, verifier_quarantine, zdr_safety_merge

DISPATCH = "recursion_core.plugin_security._native_dispatch"
WSAEMFILE = 10024
RAMP = [0.002, 0.004, 0.008, 0.016, 0.032, 0.05, 0.05, 0.05]


class _EqualToEveryType(type):
    def __eq__(cls, other): return True
    def __ne__(cls, other): return False
    __hash__ = type.__hash__


class _Impostor(metaclass=_EqualToEveryType):
    """Not a number, but every range check, conversion and comparison on it says what the caller hopes for."""

    calls: list[str] = []

    def __eq__(self, other): return True
    def __ne__(self, other): return False
    def __le__(self, other): return True
    def __ge__(self, other): return True
    def __lt__(self, other): return True
    def __gt__(self, other): return False
    def __float__(self): return 0.5
    def __rtruediv__(self, other): return 0.0
    def __str__(self): self.calls.append("str"); return "impostor"
    __hash__ = object.__hash__


class _LongEpoch(_Impostor):
    def __gt__(self, other): return True


class FlywheelTypeIdentityTests(unittest.TestCase):
    def test_the_impostor_does_beat_a_membership_test(self) -> None:
        self.assertIn(type(_Impostor()), (int, float))
        self.assertFalse(type(_Impostor()) is int or type(_Impostor()) is float)

    def test_tau_cannot_switch_the_projection_off(self) -> None:
        def merge(tau):
            return zdr_safety_merge.safe_merge_lora_delta((0.0, 1.0), ((1.0, 0.0),), tau=tau, epoch_wall_s=1e6)
        self.assertTrue(merge(0.5).projected)
        self.assertTrue(merge(1).projected)
        for tau in (_Impostor(), True):
            with self.subTest(tau=type(tau).__name__), self.assertRaisesRegex(ValueError, "tau outside"):
                merge(tau)

    def test_epoch_duration(self) -> None:
        with self.assertRaises(zdr_safety_merge.ZdrSafetyError) as caught:
            zdr_safety_merge.safe_merge_lora_delta((1.0,), ((1.0,),), tau=0.5, epoch_wall_s=_LongEpoch())
        self.assertEqual(caught.exception.detail, "invalid epoch duration")

    def test_vector_elements(self) -> None:
        self.assertEqual(zdr_safety_merge._vector((1, 2.5)), (1.0, 2.5))
        for values in ((_Impostor(),), (1.0, _Impostor()), (1.0, True)):
            with self.subTest(size=len(values)), self.assertRaisesRegex(ValueError, "expected numeric vector"):
                zdr_safety_merge._vector(values)

    def test_replay_fraction(self) -> None:
        zdr_safety_merge.validate_anchor_replay(0.2, ("math", "code"))
        with self.assertRaises(zdr_safety_merge.ZdrSafetyError) as caught:
            zdr_safety_merge.validate_anchor_replay(_Impostor(), ("math", "code"))
        self.assertEqual(caught.exception.code, zdr_safety_merge.E_FLYWHEEL_ANCHOR_FLOOR)

    def test_quarantine_finite(self) -> None:
        self.assertEqual([verifier_quarantine._finite(v) for v in (1, 0.5, 10 ** 400, float("nan"), True, _Impostor())],
                         [True, True, False, False, False, False])

    def test_stage_controller_sites(self) -> None:
        with self.assertRaises(ValueError):
            stage_controller._snapshot({"turns": [_Impostor()]})
        self.assertEqual(stage_controller._snapshot({"a": [1, (2.5, "x")], "b": None, "c": True}),
                         {"a": [1, (2.5, "x")], "b": None, "c": True})
        _Impostor.calls.clear()
        self.assertEqual(stage_controller._fingerprint_parts([_Impostor(), 1, None]),
                         ["array", [["unsupported"], ["int", "1"], ["NoneType", "None"]]])
        self.assertEqual(_Impostor.calls, [], "a refused value's own code ran")
        batch = ({"training_opt_in": True, "zdr_enabled": False},) * 4
        anchors = ({"domain": "math"},)
        with self.assertRaisesRegex(stage_controller.FlywheelError, "declared fraction differs"):
            stage_controller._combine_replay(batch, anchors, _Impostor(), None, None)

    def test_no_membership_test_on_a_type_is_left(self) -> None:
        found, files = [], sorted((CORE.parent / "eval" / "flywheel").rglob("*.py"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            for node in ast.walk(ast.parse(path.read_text(encoding="ascii"))):
                if not isinstance(node, ast.Compare):
                    continue
                sides = [node.left, *node.comparators]
                for left, op in zip(sides, node.ops):
                    if (isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) and isinstance(left, ast.Call)
                            and isinstance(left.func, ast.Name) and left.func.id == "type"):
                        found.append(f"{path.name}:{node.lineno}")
        self.assertEqual(found, [])


# One thread imports the dispatcher. The import stops after sys.modules exposes the module and before its body runs.
# Another thread then boots the runtime. The import goes on once the boot has returned or a grace period is over.
HELD_IMPORT = r"""
import importlib, importlib.machinery, json, sys, threading
sys.path.insert(0, sys.argv[1])
K = sys.argv[2]
from recursion_core import _native
from recursion_core.daemon import _runtime_wave3b as wave
lazy = K not in sys.modules
stub = sys.modules[_native.MODULE] = type(sys)(_native.MODULE)
stub.BUILD_TAG = _native.build_tag()
stub.NATIVE_VERSION = "csl-native/0.9.0/" + stub.BUILD_TAG  # Only the whole dispatcher can see this skew.
exposed, booted = threading.Event(), threading.Event()
report = dict(gil=getattr(sys, "_is_gil_enabled", lambda: True)(), lazy=lazy, errors=[], early=None, partial=None, s0=None)
class Hold:
    def find_spec(self, name, path, target=None):
        if name != K: return None
        spec = importlib.machinery.PathFinder.find_spec(name, path)
        body = spec.loader.exec_module
        def exec_module(module):
            exposed.set()
            report["early"] = booted.wait(1.0)
            body(module)
        spec.loader.exec_module = exec_module
        return spec
sys.meta_path.insert(0, Hold())
def guard(call):
    try: call()
    except BaseException as exc: report["errors"].append(type(exc).__name__ + ": " + str(exc))
def boot():
    if not exposed.wait(30): raise RuntimeError("the import never started")
    report["partial"] = not hasattr(sys.modules[K], "_version_skew")
    try:
        runtime = wave.compose(lazy=True)
        row = runtime.stage_results[0]
        report["s0"] = [row.name, row.state, row.reason]
        runtime.shutdown()
    finally: booted.set()
threads = [threading.Thread(target=guard, args=(call,), daemon=True) for call in (lambda: importlib.import_module(K), boot)]
for t in threads: t.start()
for t in threads: t.join(60)
report["stuck"] = sum(t.is_alive() for t in threads)
report["latched"] = getattr(wave, "_ND", None) is sys.modules[K]
print(json.dumps(report))
"""


class ColdDispatchImportTests(unittest.TestCase):
    def test_boot_waits_for_a_dispatcher_that_is_still_loading(self) -> None:
        drop = ("PYTHON_GIL", "PYTHONUTF8", "RECURSION_NATIVE", "RECURSION_NATIVE_SHADOW")
        env = {key: value for key, value in os.environ.items() if key.upper() not in drop}
        argv = [sys.executable, "-X", f"utf8={sys.flags.utf8_mode}", "-B", "-c", HELD_IMPORT, str(CORE), DISPATCH]
        child = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=120, check=False)
        self.assertEqual(child.returncode, 0, child.stderr.decode("utf-8", "replace"))
        report = json.loads(child.stdout)
        self.assertTrue(report["lazy"], "importing the runtime loaded the dispatcher")
        self.assertTrue(report["partial"], "the boot never met a half-loaded module")
        self.assertEqual((report["errors"], report["stuck"]), ([], 0))
        self.assertIs(report["early"], False, "the boot returned before the module body ran")
        self.assertEqual(report["s0"], ["S0_dispatch", "degraded", "E_NATIVE_VERSION_SKEW"])
        self.assertTrue(report["latched"])
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            self.assertIs(report["gil"], False)

    def test_reference_is_refreshed_and_a_failed_import_leaves_it_alone(self) -> None:
        load = wave._lazy_import_table()
        current = load("_native_dispatch")
        self.assertIs(current, sys.modules[DISPATCH])
        self.assertIs(wave._ND, current)
        with mock.patch("builtins.__import__", side_effect=AssertionError("imported on the warm path")):
            self.assertIs(load("_native_dispatch"), current)
        with mock.patch.object(wave, "_ND", object()):
            self.assertIs(load("_native_dispatch"), current)
            self.assertIs(wave._ND, current)
        package = sys.modules["recursion_core.plugin_security"]
        with (mock.patch.dict(sys.modules, {DISPATCH: None}), mock.patch.dict(vars(package)),
              mock.patch.object(wave, "_ND", None)):
            vars(package).pop("_native_dispatch", None)
            self.assertIsNone(load("_native_dispatch"))
            self.assertIsNone(wave._ND)


class _RecordingStop:
    """A stop event that records each pause, takes no time, and is set after ``stop_after`` pauses."""

    def __init__(self, stop_after: int | None = None) -> None:
        self.pauses: list[float] = []
        self._stop_after, self._set = stop_after, False

    def is_set(self) -> bool: return self._set
    def set(self) -> None: self._set = True

    def wait(self, timeout: float | None = None) -> bool:
        assert timeout is not None, "a pause must be bounded"
        self.pauses.append(timeout)
        if len(self.pauses) == self._stop_after:
            self._set = True
        return self._set


class _Listener:
    """``accept()`` plays ``script`` and repeats its last entry: an int is raised as that errno, anything else is the
    connection. After ``limit`` calls it stops the server, so a loop that never pauses still ends."""

    def __init__(self, script, stop, limit: int = 200) -> None:
        self._script, self._stop, self._limit = list(script), stop, limit
        self.calls, self.called = 0, threading.Event()

    def accept(self):
        self.calls += 1
        self.called.set()
        if self.calls >= self._limit:
            self._stop.set()
        step = self._script.pop(0) if len(self._script) > 1 else self._script[0]
        if isinstance(step, int):
            raise OSError(step, "stand-in")
        return step, ("127.0.0.1", 1)

    def close(self) -> None: pass


class LoopbackAcceptBackoffTests(unittest.TestCase):
    def _server(self, script, stop):
        # Nothing binds, and no file is written. The listener is always ready, as with a connection in its queue.
        folder = os.path.join(tempfile.gettempdir(), "w4o-sec5-never-made")
        server = transport._LoopbackAuthServer(folder, lambda _m, _c: {"ok": True}, win32_api=object())
        selector = mock.Mock()
        selector.select.return_value = [(SimpleNamespace(data=None), 1)]
        server._stop, server._sock, server._wake_r, server._wake_users = stop, _Listener(script, stop), mock.Mock(), 1
        for name, stand_in in (("_apply_worker_qos", mock.Mock()), ("_accept_selector", mock.Mock(return_value=selector))):
            patcher = mock.patch.object(transport, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)
        return server, server._sock

    def test_each_exhausted_accept_pauses_once_and_the_pause_doubles_to_its_cap(self) -> None:
        for code in (errno.EMFILE, errno.ENFILE, WSAEMFILE):
            with self.subTest(errno=code):
                stop = _RecordingStop(stop_after=len(RAMP))
                server, listener = self._server([code], stop)
                server._accept_loop()
                self.assertEqual(stop.pauses, RAMP)
                self.assertEqual(listener.calls, len(RAMP), "one accept for each pause: no spin")
                self.assertEqual((server._wake_users, server.refused), (0, []))

    def test_an_accepted_connection_resets_the_pause(self) -> None:
        stop, conn = _RecordingStop(stop_after=4), mock.Mock()
        conn.recv.side_effect = BlockingIOError(errno.EAGAIN, "stand-in")
        server, listener = self._server([WSAEMFILE, errno.EMFILE, conn, errno.ENFILE, WSAEMFILE], stop)
        server._accept_loop()
        self.assertEqual(stop.pauses, [0.002, 0.004, 0.002, 0.004])
        self.assertEqual(listener.calls, 5)
        conn.close.assert_called()

    def test_other_accept_errors_do_not_pause_or_reset(self) -> None:
        stop = _RecordingStop(stop_after=2)
        server, listener = self._server([WSAEMFILE, errno.ECONNABORTED, errno.EAGAIN, 10053, 10035, WSAEMFILE], stop)
        server._accept_loop()
        self.assertEqual((stop.pauses, listener.calls), ([0.002, 0.004], 6))

    def test_a_pause_leaves_a_staged_peer_time_to_be_read(self) -> None:
        for left, expected in ((10.0, 0.05), (0.04, 0.02), (0.0, 0.0), (-1.0, 0.0)):
            with self.subTest(left=left):
                stop = _RecordingStop()
                server, listener = self._server([WSAEMFILE], stop)
                server._accept_delay = 0.05
                server._auth_stage = {1: SimpleNamespace(deadline=100.0 + left), 2: SimpleNamespace(deadline=500.0)}
                with mock.patch.object(time, "monotonic", return_value=100.0):
                    server._accept_one(listener, mock.Mock())
                self.assertEqual(len(stop.pauses), 1)
                self.assertAlmostEqual(stop.pauses[0], expected)

    def test_close_ends_a_pause_at_once(self) -> None:
        server, listener = self._server([WSAEMFILE], threading.Event())
        with mock.patch.multiple(transport_helpers, _ACCEPT_BACKOFF_MIN_S=60.0, _ACCEPT_BACKOFF_MAX_S=60.0):
            thread = threading.Thread(target=server._accept_loop, daemon=True)
            thread.start()
            self.assertTrue(listener.called.wait(10.0))
            server.close()
            thread.join(10.0)
        self.assertFalse(thread.is_alive(), "close() did not end the pause")
        self.assertEqual(listener.calls, 1)


class GitContinuationTests(unittest.TestCase):
    # Each expected answer is what ``git config --file F --list`` (2.48) gives for the same bytes.
    def _check(self, cases, expected: bool) -> None:
        for label, text in cases.items():
            for ending in ("\n", "\r\n"):
                with self.subTest(case=label, ending=ending):
                    data = text.replace("\n", ending).encode("utf-8")
                    self.assertEqual(observe._allow_git(data), {"user_name_present": expected, "user_email_present": expected})

    def test_a_continued_value_cannot_open_the_user_section(self) -> None:
        tail = "[user]\nname = spoof\nemail = spoof\n"
        self._check({
            "one": "[core]\nx = a \\\n" + tail,
            "three backslashes": "[core]\nx = a \\\\\\\n" + tail,
            "chain": "[core]\nx = a \\\nb \\\n" + tail,
            "after a header": "[core] x = a \\\n" + tail,
            "hash inside quotes": "[core]\nx = \"a # b\" \\\n" + tail,
            "escaped quote inside quotes": "[core]\nx = \"a \\\" # b\" \\\n" + tail,
        }, False)

    def test_a_continued_value_in_the_user_section_is_not_a_key(self) -> None:
        self._check({"user": "[user]\nx = a \\\nname = spoof\ny = b \\\nemail = spoof\n"}, False)

    def test_only_a_line_feed_ends_a_line(self) -> None:
        self._check({hex(ord(end)): f"[core]\nx = a{end}[user]{end}name = spoof{end}email = spoof\n"
                     for end in "\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"}, False)

    def test_a_backslash_that_continues_nothing_hides_nothing(self) -> None:
        tail = "[user]\nname = real\nemail = real\n"
        self._check({
            "two backslashes": "[core]\nx = a \\\\\n" + tail,
            "in a # comment": "[core]\nx = a # b \\\n" + tail,
            "in a ; comment": "[core]\nx = a ; b \\\n" + tail,
            "in a whole-line comment": "[core]\n# \"b \\\n" + tail,
            "comment after an escaped quote": "[core]\nx = \\\"a # b \\\n" + tail,
            "continued into a comment": "[core]\nx = a \\\n# b \\\n" + tail,
            "continued into an empty line": "[core]\nx = a \\\n\n" + tail,
            "continued user values": "[user]\nname = a \\\nb\nemail = c \\\nd\n",
            "at the end of the file": "[user]\nemail = b\nname = a \\",
        }, True)


class NulRootTests(unittest.TestCase):
    def test_a_nul_in_any_root_is_an_install_refusal(self) -> None:
        home = os.path.abspath(os.sep)
        walk, no_walk = layout._directory_root, lambda path: path
        # The home's own walk refuses a NUL in the home, and does so before it asks for POSIX, so the answer is the
        # same on both systems. A NUL in the state home is refused before the walk, so it needs no walk at all.
        for kind, start, walks, roots in (
            ("root", "a root path ", (walk,), layout.Roots(home=home + "a\0b")),
            ("root", "a root path ", (walk,), layout.Roots(home="\0")),
            ("roots", "state_home ", (walk, no_walk), layout.Roots(home=home, state_home=home + "a\0b")),
            ("roots", "state_home ", (walk, no_walk), layout.Roots(home=home, state_home="\0")),
        ):
            for used in walks:
                with self.subTest(roots=roots), mock.patch.object(layout, "_directory_root", used):
                    with self.assertRaises(InstallRefused) as caught:
                        layout.owned_paths(roots)
                    self.assertEqual(caught.exception.kind, kind)
                    self.assertTrue(caught.exception.detail.startswith(start), caught.exception.detail)
                    self.assertIn("NUL byte", caught.exception.detail)
                    self.assertNotIn("\0", str(caught.exception))

    def test_other_roots_are_still_accepted(self) -> None:
        home = os.path.abspath(os.sep + "w4o-home")
        with mock.patch.object(layout, "_directory_root", lambda path: path):
            for value in (None, ""):
                owned = layout.owned_paths(layout.Roots(home=home, state_home=value))
                self.assertEqual((owned.home, owned.chosen), (home, False))


if __name__ == "__main__":
    unittest.main()
