"""Bounds of the desktop backends, the escrow guards, the persistence hooks and the lock and service plans.

Every case runs on every host: the OS calls are fakes, and where the host has the real thing (a FIFO, a hard
link) the same case also runs against it. No desktop, supervisor, engine or network is touched.
"""

from __future__ import annotations

import array
import ctypes
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.hostos import _computer_use_host as host_mod
from recursion_core.hostos import _cua_escrow_guards as guards
from recursion_core.hostos import _desktop_darwin as darwin_mod
from recursion_core.hostos import _desktop_win32 as win32_mod
from recursion_core.hostos import computer_use as cu
from recursion_core.hostos import cua_escrow as escrow
from recursion_core.hostos import hooks as hooks_mod
from recursion_core.hostos import persistence
from recursion_core.win32.fake import RecordingFake

SID = "S-1-5-21-1000-2000-3000-1001"
LOCAL = "D:\\Bounds\\Local"
KEY = "a1" * 32
LEAK = "hunter2-leak"
NOFOLLOW, NONBLOCK = 0x20000, 0x800  # Linux' own values, so that a real open there understands them


class SlyKey(str):
    """Holds one text and prints another."""

    __slots__ = ()

    def __str__(self):
        return "harmless"

    def __hash__(self):
        return 7


def within(test, seconds, call):
    """Run ``call`` on a thread and return what it raised or None; a call that never ends fails the test."""
    got = []

    def run():
        try:
            call()
            got.append(None)
        except BaseException as exc:  # noqa: BLE001 - handed to the test's own thread
            got.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    test.assertFalse(worker.is_alive(), "the call never ended")
    return got[0]


class _Case(unittest.TestCase):
    def refused(self, kind, code, call, *args, **kwargs):
        with self.assertRaises(kind) as caught:
            call(*args, **kwargs)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def folder(self):
        tmp = tempfile.TemporaryDirectory(prefix="hostos-bounds-")
        self.addCleanup(tmp.cleanup)
        return tmp.name


class SnapshotBoundsTests(_Case):
    def snapshot(self, value):
        return escrow._snapshot(value)

    def bad(self, value, code="E_CUA_SCHEMA_INVALID"):
        return self.refused(escrow.EscrowError, code, self.snapshot, value)

    def test_shared_containers_are_not_walked_once_per_path(self):
        for wrap in (lambda x: [x, x], lambda x: (x, x), lambda x: {"a": x, "b": x}):
            shared = wrap(1)
            for _ in range(18):  # 2**19 leaves held by 19 small containers; 40 levels are allowed
                shared = wrap(shared)
            self.bad({"extra": shared})

    def test_an_oversized_or_malformed_mapping_is_a_typed_refusal(self):
        class Foreign(dict):
            def __init__(self, pairs):
                super().__init__()
                self.pairs = pairs

            def items(self):
                return self.pairs()

        def boom():
            raise KeyError("gone")

        for label, pairs in (
            ("many", lambda: ((str(n), n) for n in range(300_000))),
            ("triples", lambda: [("a", 1, 2)]),
            ("no_pairs", lambda: [1]),
            ("raises", boom),
        ):
            with self.subTest(case=label):
                self.bad(Foreign(pairs))
        self.assertEqual({"a": 1}, self.snapshot(Foreign(lambda: [("a", 1)])))

    def test_a_key_is_judged_and_stored_as_the_text_it_holds(self):
        self.bad({SlyKey("client_phash"): "00"}, "E_CUA_CLIENT_HASH")
        self.bad({"crop_digest": {SlyKey("pdq_hash"): "00"}}, "E_CUA_PERCEPTUAL_ONLY")
        out = self.snapshot({SlyKey("pid"): 4})
        self.assertEqual({"pid": 4}, out)
        self.assertIs(str, type(next(iter(out))))
        self.bad({SlyKey("pid"): 4, "pid": 5})  # one text, two values

        class Unnamed:
            def __str__(self):
                raise RuntimeError("no name")

        self.bad({Unnamed(): 1})

    def test_ordinary_values_are_copied_as_before(self):
        live = {"n": [1, (2, {"k": "v"})], "crop_digest": {"alg": "sha256"}, 5: None}
        out = self.snapshot(live)
        self.assertEqual(live, out)
        self.assertIsNot(live["n"], out["n"])


class EscrowInputBoundsTests(_Case):
    def test_only_a_bounded_list_of_keys_pins_issuers(self):
        def pin(value):
            return escrow._normalize_trusted_issuers(value)

        many = (f"{n:064x}" for n in range(5000))
        for label, value in (("disabled_in_a_mapping", {KEY: False}), ("unbounded", many),
                             ("raising", (1 // 0 for _ in range(1)))):
            with self.subTest(case=label):
                self.refused(escrow.EscrowError, "E_CUA_UNTRUSTED_ISSUER", pin, value)
        self.assertEqual({KEY}, pin([KEY]))
        self.assertEqual({KEY}, pin(iter((KEY, KEY))))

    def test_pixels_are_exact_bytes(self):
        class Bright(bytes):
            def __getitem__(self, _index):
                return 999

        wide = array.array("H", [300] * 4)
        signed = array.array("b", [-5] * 4)
        for label, pixels in (("wide", memoryview(wide)), ("signed", memoryview(signed)),
                              ("square", memoryview(bytes(4)).cast("B", (2, 2)))):
            with self.subTest(case=label):
                self.refused(escrow.EscrowError, "E_CUA_SCHEMA_INVALID", escrow.downscale_box_gray, pixels, 2, 2, 1, 1)
        for pixels in (Bright(b"\x04" * 4), bytearray(b"\x04" * 4), memoryview(b"\x04" * 4)):
            self.assertEqual(b"\x04", escrow.downscale_box_gray(pixels, 2, 2, 1, 1))

    def test_a_fifo_swapped_in_after_the_check_is_not_waited_on(self):
        path = Path(self.folder()) / "journal"
        path.write_bytes(b"{}")
        seen = []

        def no_open(_path, flags, *_args, **_kwargs):
            seen.append(flags)
            raise OSError(5, "stop here")

        with (mock.patch.object(os, "O_NOFOLLOW", NOFOLLOW, create=True),
              mock.patch.object(os, "O_NONBLOCK", NONBLOCK, create=True), mock.patch.object(os, "open", no_open)):
            self.assertIsNone(guards.journal_bytes_match(path, b"{}"))
            with self.assertRaises(escrow.EscrowError):
                guards.read_journal_payload(path, SimpleNamespace(), max_bytes=64, error_cls=escrow.EscrowError)
            with self.assertRaises(cu.ComputerUseError):
                darwin_mod._read_bounded_regular_file(str(path), max_bytes=64)
        self.assertEqual([NOFOLLOW | NONBLOCK] * 3, [flags & (NOFOLLOW | NONBLOCK) for flags in seen])
        if hasattr(os, "mkfifo"):
            self._real_fifo(path)

    def _real_fifo(self, path):
        real_open = os.open
        reads = (
            lambda: guards.journal_bytes_match(path, b"{}"),
            lambda: guards.read_journal_payload(path, SimpleNamespace(), max_bytes=64, error_cls=escrow.EscrowError),
            lambda: darwin_mod._read_bounded_regular_file(str(path), max_bytes=64),
        )
        for read in reads:
            path.unlink()
            path.write_bytes(b"{}")

            def swap(name, flags, *args, **kwargs):
                path.unlink()
                os.mkfifo(path)
                return real_open(name, flags, *args, **kwargs)

            with mock.patch.object(os, "open", swap):
                within(self, 10, read)


class SecretNameTests(_Case):
    def shown(self, node):
        return cu.redact_accessibility_tree(node)

    def test_an_identifier_or_label_that_names_a_secret_hides_its_value(self):
        for ident in ("api_key", "apiKey", "private-key", "user_pwd", "otp_code", "otpCode", "totp", "cvv", "card_cvc2",
                      "userSSN", "bearer", "account_pins"):
            for attr in ("id", "name", "ariaLabel"):
                with self.subTest(ident=ident, attr=attr):
                    self.assertNotIn(LEAK, str(self.shown({"role": "textbox", attr: ident, "value": LEAK})))
        for label in ("API key", "Your private key", "Enter OTP", "CVV (3 digits)", "SSN:", "Old and new PINs",
                      "Your Pass\u00adword", "\uff30\uff21\uff33\uff33\uff37\uff2f\uff32\uff24", "Your sec\u200bret"):
            with self.subTest(label=ascii(label)):
                self.assertNotIn(LEAK, str(self.shown({"role": "textbox", "name": label, "value": LEAK})))
        full_width = {"role": "text", "\uff50\uff57\uff44": LEAK, "value": LEAK}
        self.assertNotIn(LEAK, str(self.shown(full_width)))

    def test_ordinary_names_stay_visible(self):
        for name in ("cookie_banner", "Accept cookies", "laptop", "Keyboard", "Key features", "spinner", "Opinions",
                     "tokenCount", "pin_tab", "Caf\u00e9 menu", "\u8bbe\u7f6e"):
            node = {"role": "text", "id": name, "name": name, "value": "plain"}
            with self.subTest(name=ascii(name)):
                self.assertEqual(node, self.shown(node))


class _WinApi:
    def __init__(self, keyboard=(), mouse=()):
        self.calls = []
        self.script = {"key": list(keyboard), "mouse": list(mouse)}

    def is_interactive_station(self):
        return True

    def screen_size(self):
        return 320, 200

    def set_cursor_pos(self, x, y):
        self.calls.append(("cursor", (x, y)))
        return True

    def _send(self, kind, events):
        self.calls.append((kind, list(events)))
        step = self.script[kind].pop(0) if self.script[kind] else len(events)
        if isinstance(step, BaseException):
            raise step
        return step

    def send_mouse(self, events):
        return self._send("mouse", events)

    def send_keyboard(self, events):
        return self._send("key", events)


class _MacApi:
    def __init__(self):
        self.calls = []

    def screen_size(self):
        return 320, 200

    def accessibility_trusted(self):
        return True

    def screen_capture_access(self):
        return True

    def __getattr__(self, name):
        if not name.startswith("post_"):
            raise AttributeError(name)
        return lambda *args: self.calls.append((name, args))


class Shifty(dict):
    """Answers ``get`` with what it stores and an index with something else."""

    def __getitem__(self, key):
        return 99999


HUGE = 10 ** 5000  # too long to print: repr() of it raises
HOSTILE_INPUT = (
    ("type_text", {"text": "ls\x1b[2J"}), ("type_text", {"text": "yes\r"}), ("type_text", {"text": "a\u202eb"}),
    ("type_text", {"text": "a\x00b"}), ("type_text", {"text": "x" * 5000}), ("type_text", {"text": ""}),
    ("type_text", {"text": ["x"]}), ("key_press", {"key": "c", "modifiers": "xyz"}),
    ("key_press", {"key": "c", "modifiers": ["a"]}), ("key_press", {"key": "c", "modifiers": ["enter"]}),
    ("key_press", {"key": "shift", "modifiers": []}), ("key_press", {"key": "nope", "modifiers": []}),
    ("click", {"x": 1, "y": 1, "button": "left", "clicks": 500}),
    ("click", {"x": 1, "y": 1, "button": "left", "clicks": True}),
    ("click", {"x": 1, "y": 1, "button": HUGE, "clicks": 1}), ("move", {"x": HUGE, "y": 1}),
    ("move", {"x": 320, "y": 1}), ("move", {"x": -1, "y": 1}), ("move", {"x": True, "y": 1}), ("move", {"x": 1.0, "y": 1}),
    ("move", {"x": float("nan"), "y": 1}), ("move", {"x": 1}), ("move", {"x": 1, "y": 1, "then": "x"}),
    ("move", {"x": 1, "y": 1, 3: 4}), ("move", [("x", 1), ("y", 1)]), ("scroll", {"dx": 0, "dy": 10 ** 9}),
    ("scroll", {"dx": 0, "dy": 5, "x": 1}), ("drag", {"x": 1, "y": 1, "to_x": 999, "to_y": 1, "button": "left"}),
    ("screenshot", {}), (["move"], {"x": 1, "y": 1}),
)


class LastGateTests(_Case):
    """An escrow actuator hands its caller's arguments to ``execute`` with no normalization before it."""

    def backends(self):
        for plat, api in (("win32", _WinApi()), ("darwin", _MacApi()), ("linux", None)):
            backend = host_mod.HostDesktopBackend(
                platform=plat, native_desktop=True, native_api=api, width=320, height=200, trusted_bin_dirs=(),
            )
            sent = [] if api is None else api.calls
            backend._resolve_binary = lambda name: "/usr/bin/" + name
            backend._run_pinned = lambda argv, _sent=sent, **_kw: _sent.append(argv) or b""
            yield plat, backend, sent

    def test_no_os_event_follows_a_hostile_argument(self):
        with mock.patch.dict(os.environ, {"DISPLAY": ":1"}):
            for plat, backend, sent in self.backends():
                for action, args in HOSTILE_INPUT:
                    with self.subTest(platform=plat, action=action, args=ascii(type(args)), at=HOSTILE_INPUT.index((action, args))):
                        with self.assertRaises(cu.ComputerUseError) as caught:
                            backend.execute(action, args)
                        self.assertIn(caught.exception.code, ("request_invalid", "unavailable"))
                        self.assertEqual([], sent)
                        sent.clear()

    def test_the_native_dispatchers_hold_the_same_gate(self):
        def mac(action, args, api):
            return darwin_mod.darwin_execute_input(
                action, args, api=api, resolve_binary=lambda name: name, run_pinned=lambda *_a, **_k: b"",
            )

        for run, make in ((lambda a, b, api: win32_mod.win32_execute_input(a, b, api=api), _WinApi), (mac, _MacApi)):
            for index, (action, args) in enumerate(HOSTILE_INPUT):
                api = make()
                with self.subTest(api=make.__name__, at=index):
                    self.refused(cu.ComputerUseError, "request_invalid", run, action, args, api)
                    self.assertEqual([], api.calls)

    def test_what_is_checked_is_what_is_sent(self):
        with mock.patch.dict(os.environ, {"DISPLAY": ":1"}):
            for plat, backend, sent in self.backends():
                with self.subTest(platform=plat):
                    self.assertTrue(backend.execute("move", Shifty(x=5, y=6))["executed"])
                    self.assertNotIn("99999", repr(sent))
                    self.assertIn("5", repr(sent))

    def test_valid_input_is_sent_as_before(self):
        with mock.patch.dict(os.environ, {"DISPLAY": ":1"}):
            for plat, backend, sent in self.backends():
                for action, args in (
                    ("click", {"x": 319, "y": 199, "button": "right", "clicks": 3}), ("type_text", {"text": "a\tb\n\u00e9"}),
                    ("key_press", {"key": "c", "modifiers": ["ctrl", "shift"]}), ("scroll", {"dx": 0, "dy": -300}),
                ):
                    with self.subTest(platform=plat, action=action):
                        sent.clear()
                        self.assertTrue(backend.execute(action, args)["executed"])
                        self.assertTrue(sent)


class BackendSettingsTests(_Case):
    def test_settings_of_another_type_never_enable_or_loosen_the_backend(self):
        nan, inf = float("nan"), float("inf")
        for name, values in (
            ("native_desktop", ("false", "", 0, 1, [])), ("timeout_s", (nan, inf, True, "5", None)),
            ("width", (True, "9", nan, inf)), ("height", (False, "9", nan, -inf)),
            ("trusted_bin_dirs", ("/opt/bin", b"/opt", {"/opt/bin": 1})),
        ):
            for value in values:
                with self.subTest(setting=name, value=repr(value)):
                    self.refused(cu.ComputerUseError, "request_invalid", host_mod.HostDesktopBackend, **{name: value})

    def test_exact_settings_clamp_as_before(self):
        made = host_mod.HostDesktopBackend(width=0, height=99999, timeout_s=10 ** 400, trusted_bin_dirs=["/usr/bin"])
        self.assertEqual((1, cu.MAX_SCREEN_DIM), (made._width, made._height))
        self.assertEqual((30.0, ("/usr/bin",)), (made._timeout_s, made._trusted_bin_dirs))
        self.assertEqual(0.2, host_mod.HostDesktopBackend(timeout_s=-3)._timeout_s)

    def test_a_probe_answers_when_the_os_refuses(self):
        class OldWindows(_WinApi):
            def screen_size(self):  # what _dpi_aware raises where per-monitor-v2 awareness does not exist
                raise cu.ComputerUseError("unavailable", "host_desktop_unavailable", "no awareness context")

        backend = host_mod.HostDesktopBackend(platform="win32", native_desktop=True, native_api=OldWindows())
        self.assertIs(False, backend.capabilities()["display_available"])
        self.refused(cu.ComputerUseError, "unavailable", backend.check_available, "click")
        self.refused(cu.ComputerUseError, "request_invalid", backend.check_available, ["click"])

    def test_an_argument_no_process_takes_is_a_typed_refusal(self):
        for bad in ("a\x00b",):
            self.refused(cu.ComputerUseError, "unavailable", host_mod.HostDesktopBackend()._run_pinned, [sys.executable, bad])


class HeldInputTests(_Case):
    """A key or a button left down would act on everything the person does next."""

    UP = win32_mod._Win32NativeApi.KEYEVENTF_KEYUP

    def test_win32_release_survives_errors_and_interruptions(self):
        chord = {"key": "a", "modifiers": ["ctrl", "shift"]}
        vk = win32_mod.WIN32_VK_MAP
        for label, step, raised in (("error", OSError("busy"), cu.ComputerUseError),
                                    ("interruption", KeyboardInterrupt(), KeyboardInterrupt)):
            with self.subTest(case=label):
                api = _WinApi(keyboard=[2, step])  # ctrl and shift went down, then the first release fails
                with self.assertRaises(raised):
                    win32_mod.win32_execute_input("key_press", chord, api=api)
                self.assertEqual(("key", [(vk["shift"], 0, self.UP), (vk["ctrl"], 0, self.UP)]), api.calls[-1])
                self.assertEqual(3, len(api.calls))
        gone = _WinApi(keyboard=[2] + [OSError("gone")] * 9)
        self.refused(cu.ComputerUseError, "unavailable", win32_mod.win32_execute_input, "key_press", chord, api=gone)
        self.assertEqual(4, len(gone.calls))  # bounded

    def mac(self, fail_at=None, fail_field=False):
        live, posted, made = set(), [], []

        def create(*args):
            made.append(args)
            live.add(len(made))
            return len(made)

        def post(_tap, evt):
            posted.append(evt)
            if len(posted) == fail_at:
                raise KeyboardInterrupt

        def field(*_args):
            if fail_field:
                raise KeyboardInterrupt

        api = object.__new__(darwin_mod._DarwinNativeApi)
        api._ctypes, api._CGPoint = ctypes, lambda x, y: (x, y)
        api._cf = SimpleNamespace(CFRelease=live.remove)
        api._cg = SimpleNamespace(
            CGEventCreateMouseEvent=create, CGEventCreateKeyboardEvent=create, CGEventCreateScrollWheelEvent2=create,
            CGEventPost=post, CGEventSetIntegerValueField=field, CGEventSetFlags=field,
            CGEventKeyboardSetUnicodeString=field,
        )
        return api, live, posted

    def test_darwin_lets_go_of_what_it_pressed_when_interrupted(self):
        for label, call, fail_at, want in (
            ("click", lambda api: api.post_click(1, 2, "left", 2), 1, [1, 2]),
            ("second_click", lambda api: api.post_click(1, 2, "left", 2), 3, [1, 2, 3, 4]),
            ("drag", lambda api: api.post_drag(1, 2, 3, 4, "left"), 1, [1, 3]),
            ("chord", lambda api: api.post_key_press("c", ["cmd", "shift"]), 1, [1, 4, 5, 6]),
            ("chord_release", lambda api: api.post_key_press("c", ["cmd", "shift"]), 4, [1, 2, 3, 4, 5, 6]),
            ("text", lambda api: api.post_type_text("ab"), 1, [1, 2]),
        ):
            with self.subTest(case=label):
                api, live, posted = self.mac(fail_at)
                with self.assertRaises(KeyboardInterrupt):
                    call(api)
                self.assertEqual(want, posted)
                self.assertEqual(set(), live)

    def test_darwin_releases_every_event_when_building_one_fails(self):
        for label, call, field, raised in (
            ("surrogate", lambda api: api.post_type_text("ab\ud800"), False, UnicodeEncodeError),
            ("modifier", lambda api: api.post_key_press("c", ["cmd", "enter"]), False, KeyError),
            ("text_field", lambda api: api.post_type_text("a"), True, KeyboardInterrupt),
            ("click_field", lambda api: api.post_click(1, 2, "left", 1), True, KeyboardInterrupt),
            ("flags", lambda api: api.post_key_press("c", ["cmd"]), True, KeyboardInterrupt),
        ):
            with self.subTest(case=label):
                api, live, posted = self.mac(fail_field=field)
                with self.assertRaises(raised):
                    call(api)
                self.assertEqual(([], set()), (posted, live))

    def test_darwin_posts_whole_sequences_in_order(self):
        for call, count in ((lambda api: api.post_move(1, 2), 1), (lambda api: api.post_click(1, 2, "right", 3), 6),
                            (lambda api: api.post_drag(1, 2, 3, 4, "left"), 3), (lambda api: api.post_scroll(1, 1, 5, 6), 2),
                            (lambda api: api.post_key_press("c", ["cmd"]), 4),
                            (lambda api: api.post_type_text("a\n\U0001f600"), 6)):
            api, live, posted = self.mac()
            call(api)
            self.assertEqual((list(range(1, count + 1)), set()), (posted, live))


class PosixLockTests(_Case):
    def acquire(self, links=(1, 1), mode=0o600, fchmod_error=None):
        """Take the lock with every OS call faked; ``links`` are the link counts before and under the flock."""
        self.log, flocked = [], []

        def fstat(fd):
            if fd == 701:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1000, st_nlink=2)
            return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=1000, st_nlink=links[1 if flocked else 0])

        def fchmod(fd, bits):
            self.log.append(("fchmod", fd, bits))
            if fchmod_error is not None:
                raise fchmod_error

        fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=lambda fd, op: flocked.append((fd, op)))
        opened = iter((701, 702))
        with (mock.patch.dict(sys.modules, {"fcntl": fcntl}),
              mock.patch.object(os, "geteuid", lambda: 1000, create=True),
              mock.patch.object(os, "O_NOFOLLOW", NOFOLLOW, create=True),
              mock.patch.object(os, "O_DIRECTORY", 0x10000, create=True),
              mock.patch.object(os, "fchmod", fchmod, create=True),
              mock.patch.object(os, "open", lambda *_a, **_k: next(opened)), mock.patch.object(os, "fstat", fstat),
              mock.patch.object(os, "close", lambda fd: self.log.append(("close", fd)))):
            lock = persistence.LinuxPersistence().acquire_instance_lock("/srv/state", create=False)
            lock.release()

    def test_a_lock_file_with_another_name_is_refused_before_its_mode_changes(self):
        for label, links in (("linked", (2, 2)), ("linked_meanwhile", (1, 2)), ("deleted_meanwhile", (1, 0))):
            with self.subTest(case=label):
                refusal = self.refused(persistence.PersistenceRefused, "scope_refused", self.acquire, links, 0o644)
                self.assertEqual("lock_hard_linked", refusal.reason)
                self.assertEqual([("close", 701), ("close", 702)], self.log)
        self.acquire(mode=0o644)
        self.assertIn(("fchmod", 702, 0o600), self.log)
        if os.name == "posix":
            self._real_link()

    def _real_link(self):
        state = os.path.join(self.folder(), "state")
        os.mkdir(state, 0o700)
        other = os.path.join(state, "shared.txt")
        with open(other, "w", encoding="ascii") as handle:
            handle.write("mine")
        os.chmod(other, 0o644)
        os.link(other, os.path.join(state, persistence.POSIX_LOCK_NAME))
        refusal = self.refused(persistence.PersistenceRefused, "scope_refused",
                               persistence.LinuxPersistence().acquire_instance_lock, state)
        self.assertEqual("lock_hard_linked", refusal.reason)
        self.assertEqual(0o644, stat.S_IMODE(os.stat(other).st_mode))

    def test_an_os_error_on_the_open_lock_file_is_typed(self):
        refusal = self.refused(persistence.PersistenceRefused, "unavailable", self.acquire, (1, 1), 0o644, OSError(30, "ro"))
        self.assertEqual("lock_failed", refusal.reason)
        self.assertEqual(("close", 702), self.log[-1])


class ReleaseTests(_Case):
    def lock(self, releaser=lambda: None):
        return persistence.InstanceLock(path="/srv/bounds/x.lock", backend="posix_flock", releaser=releaser)

    def test_every_listener_hears_of_a_release(self):
        heard = []

        def stop(_lock):
            heard.append("stop")
            raise KeyboardInterrupt

        def fail(_lock):
            heard.append("fail")
            raise RuntimeError

        lock = self.lock()
        for listener in (stop, fail, lambda _lock: heard.append("last")):
            lock.add_release_listener(listener)
        with self.assertRaises(KeyboardInterrupt):
            lock.release()
        self.assertEqual(["stop", "fail", "last"], heard)

    def test_an_interrupted_handoff_still_tells_the_listeners(self):
        heard, dropped, kept = [], [], []

        def adopt(handed_off):
            kept.append(handed_off)
            raise KeyboardInterrupt

        lock = self.lock(lambda: dropped.append(1))
        lock.add_release_listener(adopt, take_ownership=True)
        lock.add_release_listener(lambda _lock: heard.append("last"))
        with self.assertRaises(KeyboardInterrupt):
            lock.release()
        self.assertEqual((["last"], []), (heard, dropped))  # the OS lock may guard open stores: it stays held
        kept[0].release()
        self.assertEqual([1], dropped)

    def test_a_failed_releaser_is_reported_and_a_failed_handoff_drops_the_lock(self):
        heard, dropped = [], []
        broken = self.lock(mock.Mock(side_effect=OSError("close")))
        broken.add_release_listener(lambda _lock: heard.append(1))
        with self.assertRaises(OSError):
            broken.release()
        self.assertEqual([1], heard)
        lock = self.lock(lambda: dropped.append(1))
        lock.add_release_listener(mock.Mock(side_effect=RuntimeError), take_ownership=True)
        lock.release()
        self.assertEqual([1], dropped)


class PlanAndPathTests(_Case):
    LINUX, DARWIN, WIN = persistence.LinuxPersistence(), persistence.DarwinPersistence(), persistence.Win32Persistence()

    def plan_refused(self, reason, host, **kwargs):
        refusal = self.refused(persistence.PersistenceRefused, "request_invalid", host.plan_service, "install", **kwargs)
        self.assertEqual(reason, refusal.reason)

    def test_a_program_is_never_split_into_letters(self):
        for host in (self.LINUX, self.DARWIN):
            for value in ("/usr/bin/py", b"/bin/py", {"/usr/bin/py": 1}, iter(("/usr/bin/py",)), 5):
                with self.subTest(host=host.platform, value=type(value).__name__):
                    self.plan_refused("exec_args", host, exec_args=value)
            for value in (("/usr/bin/py", "-I"), ["/usr/bin/py", "-I"]):
                self.assertIn("/usr/bin/py", host.plan_service("install", exec_args=value).artifact_text)

    def test_a_plan_refuses_the_parent_segment_the_state_root_check_refuses(self):
        for path in ("/srv/link/../state", "/srv/..", "/../srv"):
            with self.subTest(path=path):
                self.plan_refused("state_home_invalid", self.LINUX, state_home=path)
                self.plan_refused("state_home", self.DARWIN, state_home=path)
                self.plan_refused("log_dir", self.DARWIN, log_dir=path)
                self.plan_refused("plist", self.DARWIN, plist=path + "/a.plist")
        self.assertEqual("/srv/a..b/recursion", self.LINUX.plan_service("install", state_home="/srv/a..b").state_dir)

    def test_a_plist_planned_on_windows_is_xml(self):
        windows = SimpleNamespace(path=SimpleNamespace(isabs=lambda _path: False))
        with mock.patch.object(persistence, "os", windows):
            for bad in ("\x01", "\x1f", "\ufffe", "\uffff"):
                with self.subTest(char=ascii(bad)):
                    self.plan_refused("state_home", self.DARWIN, state_home=f"/srv/{bad}")
                    self.plan_refused("log_dir", self.DARWIN, log_dir=f"/srv/{bad}")
            self.assertIn("<string>/srv/caf\u00e9</string>",
                          self.DARWIN.plan_service("install", state_home="/srv/caf\u00e9").artifact_text)

    def test_a_lock_path_refusal_is_typed(self):
        for path in ("\\\\server\\share\\state", "relative", "C:\\a\\..\\b", "C:\\con", "C:\\a:stream", None):
            with self.subTest(path=path):
                refusal = self.refused(persistence.PersistenceRefused, "request_invalid", self.WIN.expected_lock_path, path)
                self.assertEqual("path_refused", refusal.reason)

    def test_one_lock_file_has_one_key(self):
        key = persistence.canonical_lock_key
        self.assertEqual(key("\\\\srv\\share\\x.lock"), key("\\\\?\\Unc\\srv\\share\\x.lock"))

    def test_a_failed_release_on_the_way_down_leaves_no_handle_open(self):
        class Flaky(RecordingFake):
            failed = False

            def release_handle(self, handle):
                super().release_handle(handle)
                if not self.failed:
                    self.failed = True
                    raise OSError("close")

        fake = Flaky(user_sid=SID, local_appdata=LOCAL)
        refusal = self.refused(persistence.PersistenceRefused, "unavailable", self.WIN.verify_state_root, create=True, api=fake)
        self.assertEqual("state_dir_unavailable", refusal.reason)
        self.assertEqual([], fake.open_handles())


class _Hooks:
    """What the persistence service needs of a composition."""

    def __init__(self, on_service=lambda _self: None, on_close=lambda: None):
        self.on_service, self.begin_close, self.services = on_service, on_close, []

    def service(self, svc, *, first=False):
        self.on_service(self)
        self.services.append((svc, first))


class PersistenceServiceTests(_Case):
    def setUp(self):
        self.tree = {}
        self.root = self.folder()

    def fake(self, state_abs=None):
        name = "" if state_abs is None else os.path.basename(state_abs)
        return RecordingFake(user_sid=SID, local_appdata=f"{LOCAL}\\{name or 'main'}", tree=self.tree)

    def service(self, hooks=None):
        svc = hooks_mod.HostPersistenceService(hooks=hooks, platform="win32", api_factory=self.fake)
        self.addCleanup(svc.release_for_composition)
        return svc

    def context(self, name="main"):
        return SimpleNamespace(state_dir=os.path.join(self.root, name))

    def is_held(self, name="main"):
        try:
            persistence.persistence_for("win32").acquire_instance_lock(api=self.fake(name)).release()
        except persistence.PersistenceRefused as refusal:
            self.assertEqual("already_running", refusal.reason)
            return True
        return False

    def test_a_failing_close_does_not_drop_the_adopted_lock(self):
        hooks = _Hooks(on_close=mock.Mock(side_effect=RuntimeError("gate")))
        svc = self.service(hooks)
        outer = persistence.persistence_for("win32").acquire_instance_lock(api=self.fake("main"))
        svc.start(self.context())
        self.assertEqual("process", svc.status()["lock_owner"])
        with self.assertLogs(hooks_mod.__name__, "ERROR"):
            outer.release()
        hooks.begin_close.assert_called_once_with()
        self.assertFalse(svc.ready)
        self.assertTrue(self.is_held(), "the stores are still open under this lock")
        svc.stop()
        self.assertFalse(self.is_held())

    def test_a_state_folder_the_stores_would_not_open_is_refused(self):
        svc = self.service()
        for raw in (os.path.join(self.root, "link", "..", "main"), "..", "", b"state", "sta\x00te"):
            with self.subTest(raw=raw):
                refusal = self.refused(persistence.PersistenceRefused, "request_invalid", svc.start, SimpleNamespace(state_dir=raw))
                self.assertEqual("path_refused", refusal.reason)
                self.assertFalse(svc.status()["lock_held"])
        svc.start(SimpleNamespace(state_dir=Path(self.root) / "a..b"))
        self.assertTrue(svc.ready)

    def test_only_the_composition_drops_its_lock(self):
        svc = self.service()
        svc.acquire_for_composition(self.context())
        svc.start(SimpleNamespace(state_dir=None))
        self.assertTrue(self.is_held())
        refusal = self.refused(persistence.PersistenceRefused, "scope_refused", svc.start, self.context("other"))
        self.assertEqual("already_running", refusal.reason)
        self.assertTrue(self.is_held())
        self.assertFalse(self.is_held("other"))
        svc.start(self.context())
        self.assertTrue(svc.ready)
        svc.release_for_composition()
        self.assertFalse(self.is_held())
        svc.start(self.context("other"))  # with no composition a service moves freely
        svc.start(SimpleNamespace(state_dir=None))
        self.assertFalse(self.is_held("other"))

    def test_registration_runs_outside_the_lookup_lock(self):
        found = []
        hooks = _Hooks(on_service=lambda own: found.extend((hooks_mod.find_service(own), hooks_mod.install(own))))
        with mock.patch.object(hooks_mod, "_SERVICE_LOCKS_LOCK", threading.Lock()):
            self.assertIsNone(within(self, 5, lambda: hooks_mod.install(hooks)))
            svc = hooks_mod.service_of(hooks)
            self.assertEqual(([svc, svc], [(svc, True)]), (found, hooks.services))

            def refuse(_own):
                raise RuntimeError("frozen")

            frozen = _Hooks(on_service=refuse)
            self.assertIsInstance(within(self, 5, lambda: hooks_mod.install(frozen)), RuntimeError)
            self.assertIsNone(hooks_mod.find_service(frozen))

    def test_a_failed_cleanup_still_gives_the_key_back(self):
        path = os.path.join(self.root, "x.lock")
        lock = mock.Mock(held=True)
        lock.release.side_effect = OSError("close")
        backend = mock.Mock()
        backend.expected_lock_path.side_effect = [path, KeyboardInterrupt]
        backend.verify_and_acquire_lock.return_value = (SimpleNamespace(path=self.root), lock)
        svc = hooks_mod.HostPersistenceService(platform="linux")
        key = persistence.canonical_lock_key(path)
        self.addCleanup(hooks_mod._SERVICE_ACTIVE_KEYS.pop, key, None)
        with mock.patch.object(hooks_mod, "persistence_for", return_value=backend), self.assertRaises(OSError):
            svc.start(self.context())
        lock.release.assert_called_once_with()
        self.assertNotIn(key, hooks_mod._SERVICE_ACTIVE_KEYS)


if __name__ == "__main__":
    unittest.main()
