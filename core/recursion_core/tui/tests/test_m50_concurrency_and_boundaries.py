"""Regression tests for shared state, input boundaries and frame accounting."""

import copy
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from recursion_core.daemon_install import InstallRefused, layout, unit
from recursion_core.gui.workspace_widgets import WorkspaceWidgets, _slot_available_ops
from recursion_core.shown_address import _shown_plain_cached, shown_address
from recursion_core.tui.frame_budget import FrameScheduler, INPUT_ECHO, PREFETCH, VirtualClock, Work
from recursion_core.tui.keymap import Keymap, key_name, load
from recursion_core.tui.keys import KeyDecoder
from recursion_core.tui.protocol import LIST_INCOMPLETE, list_all_runs
from recursion_core.win32.fake import RecordingFake
from recursion_core.win32.lock import UserLock


def race(first, second):
    """Start both operations together and propagate either worker's exception."""
    ready = threading.Barrier(2, timeout=10)

    def run(operation):
        ready.wait()
        return operation()

    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(run, (first, second)))


class AddressTests(unittest.TestCase):
    origin = "http://127.0.0.1:8080"

    def setUp(self):
        _shown_plain_cached.cache_clear()
        self.addCleanup(_shown_plain_cached.cache_clear)

    def test_only_clean_origins_enter_the_cache_by_default(self):
        for url in (self.origin, self.origin + "/", "http://[::1]:8080"):
            for _ in range(2):
                shown_address(url, schemes=("http",))
        cached = _shown_plain_cached.cache_info()
        self.assertEqual((cached.hits, cached.misses, cached.currsize), (3, 3, 3))

        for suffix in ("/hooks/example-token", "/token/", "//", "/plain"):
            with self.subTest(suffix=suffix):
                self.assertIn("<path not shown>", shown_address(self.origin + suffix, schemes=("http",)))
                self.assertEqual(_shown_plain_cached.cache_info(), cached)

    def test_allowed_plain_paths_hit_on_repeat(self):
        for url in ("https://example.org/plain", "https://example.org/frame", self.origin + "/plain",
                    "http://[::1]/a-b_c.1"):
            with self.subTest(url=url):
                _shown_plain_cached.cache_clear()
                for _ in range(2):
                    self.assertEqual(shown_address(url, schemes=("http", "https"), plain_path=True), url)
                cached = _shown_plain_cached.cache_info()
                self.assertEqual((cached.hits, cached.misses, cached.currsize), (1, 1, 1))

    def test_hidden_parts_and_invalid_authorities_bypass_the_cache(self):
        cached = _shown_plain_cached.cache_info()
        for plain_path in (False, True):
            for suffix in ("/token=secret", "/a:b", "/;param", ";param", "\\token", "/a b", "\nsecond-line",
                           "\tother", "\x00", "\n", " ", "?query", "#fragment", "/a@b", "/%41", "/\xe9"):
                with self.subTest(suffix=suffix, plain_path=plain_path):
                    shown_address(self.origin + suffix, schemes=("http",), plain_path=plain_path)
                    self.assertEqual(_shown_plain_cached.cache_info(), cached)
            for url in (self.origin, self.origin + "/plain"):
                with self.subTest(url=url, plain_path=plain_path):
                    self.assertIn("<scheme not shown>", shown_address(url, plain_path=plain_path))
                    shown_address(url, schemes=("https",), plain_path=plain_path)
                    self.assertEqual(_shown_plain_cached.cache_info(), cached)
            for url in ("//example.org/plain", "http:///plain", "http://user@host/plain", "http://bad!host/plain",
                        "http://host:99999/plain", "http://host:bad/plain", "http://host:/plain",
                        "http://[:::1]/plain", "http://[::1]extra/plain", "http://[::1]:65536/plain"):
                with self.subTest(url=url, plain_path=plain_path):
                    shown_address(url, schemes=("http",), plain_path=plain_path)
                    self.assertEqual(_shown_plain_cached.cache_info(), cached)


class ConcurrentAccessTests(unittest.TestCase):
    def test_two_releases_close_one_handle(self):
        api = RecordingFake("S-1-5-21-1-2-3-1001", r"C:\Local")
        held = UserLock(api).acquire()
        held.verify_held()
        handle = held._handle
        with patch.object(api, "release_handle", wraps=api.release_handle) as release:
            race(held.release, held.release)
            release.assert_called_once_with(handle)
        self.assertEqual(api.open_handles(), [])
        with held:
            held.verify_held()

    def test_clients_cannot_bind_overlapping_prefixes(self):
        base = Keymap()
        short, long = base.for_client(), base.for_client()
        self.assertIs(short._lock, long._lock)
        results = race(lambda: short.bind("runs", "v", "runs.next"),
                       lambda: long.bind("runs", "v v", "runs.prev"))
        self.assertEqual(results.count(None), 1)
        self.assertIn("overlaps", results[1 - results.index(None)])
        winner = {("v",): "runs.next"} if results[0] is None else {("v", "v"): "runs.prev"}
        self.assertEqual(base.view("runs"), winner)
        self.assertIsNone(short.unbind("runs", " ".join(next(iter(winner)))))
        self.assertEqual(long.view("runs"), {})

    def test_copies_share_only_their_own_bindings_and_lock(self):
        base = Keymap()
        first, second = copy.deepcopy((base, base.for_client()))
        self.assertIs(first._lock, second._lock)
        self.assertIsNot(first._lock, base._lock)
        self.assertIsNone(first.bind("runs", "v", "runs.next"))
        self.assertEqual(second.feed("v", "runs"), "runs.next")
        loaded = load('version = 1\n[bindings.runs]\nv = "none"\n', first)
        self.assertEqual(loaded.notes, [])
        self.assertEqual(loaded.view("runs"), {})
        self.assertEqual(first.view("runs"), {("v",): "runs.next"})
        self.assertEqual(base.view("runs"), {})

    def test_bindings_use_the_same_unicode_version_as_the_decoder(self):
        for prefix, escape in (("", ""), ("alt+", "\x1b")):
            with self.subTest(prefix=prefix):
                new = "\U0001fae9"
                self.assertEqual(KeyDecoder().feed(escape + new), [])
                self.assertIsNone(key_name(prefix + new))
                self.assertIsNotNone(Keymap().bind("runs", prefix + new, "runs.next"))
                self.assertEqual(key_name(prefix + "\u00e9"), prefix + "\u00e9")


class FrameTests(unittest.TestCase):
    def test_widgets_compile_stop_and_resume_with_a_queued_patch(self):
        clock = VirtualClock()
        widgets = WorkspaceWidgets(clock=clock)
        doc = {
            "version": "s1.widgets/1", "scope": "#workspace",
            "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959",
                      "ui": "#767676", "large_pt": 18, "large_bold": False},
            "widgets": [{"type": "DiffAndFormCard", "id": "change", "title": "Delta", "live": "polite",
                         "added_lines": 2, "removed_lines": 1, "reversibility": "reversible", "controls": [],
                         "actions": [{"type": "ActionButton", "label": "Apply", "action_id": "apply",
                                      "target": {"width": 44, "height": 44}}]}],
        }
        self.assertTrue(widgets.note_update())
        first = widgets.compile(doc)
        self.assertEqual(first["code"], "ok")
        self.assertEqual(first["frame_budget"]["epoch"], 1)
        self.assertEqual(widgets.stop_session(), 1)
        self.assertEqual(widgets.compile(doc)["detail"], "STOPPED")
        self.assertEqual(widgets.stop_session(), 1)
        clock.advance(first["frame_budget"]["slot_ns"])
        resumed = widgets.compile(doc, resume=True)
        self.assertEqual(resumed["code"], "ok")
        self.assertEqual(resumed["frame_budget"]["epoch"], 2)
        self.assertTrue(resumed["render_patch"]["full"])

    def test_widget_budget_and_stop_fence_read_the_integer_directly(self):
        frames = FrameScheduler(clock=VirtualClock(), budget_ops=10)
        with patch.object(FrameScheduler, "_retired", None):
            self.assertIsNone(WorkspaceWidgets._retired_epoch_of(frames))
            frames.stop()
            frames.resume()
            self.assertEqual(WorkspaceWidgets._retired_epoch_of(frames), 1)
            # Simulate stale work alongside a live offer and the already charged viewport patch.
            with frames._lock:
                frames._lanes[INPUT_ECHO].append(Work(INPUT_ECHO, "stale", 5, 1, Mock()))
            self.assertTrue(frames.offer(INPUT_ECHO, "live", 3, Mock()))
            self.assertTrue(frames.note_token())
            self.assertEqual(_slot_available_ops(frames), 7)

    def test_retired_view_tracks_epochs_without_storing_them(self):
        frames = FrameScheduler(clock=VirtualClock())
        retired = frames._retired
        self.assertFalse(retired)
        self.assertEqual(list(retired), [])
        frames.stop()
        frames.resume()
        frames.stop()
        self.assertTrue(retired)
        self.assertEqual(len(retired), 2)
        self.assertEqual(list(retired), [1, 2])
        for epoch in (1, 2):
            self.assertIn(epoch, retired)
        for epoch in (0, True, 2.0, 3):
            self.assertNotIn(epoch, retired)
        with frames._lock:
            for epoch in (1, 2.0, 3):
                retired.discard(epoch)
            self.assertEqual(list(retired), [1, 2])
            retired.discard(2)
            self.assertEqual(list(frames._retired), [1])
        self.assertNotIn("_retired", vars(frames))
        self.assertIs(type(frames._retired_up_to), int)

    def test_failed_callback_preserves_spent_ops_and_patch_count(self):
        clock = VirtualClock()
        frames = FrameScheduler(clock=clock, budget_ops=5)
        calls = []

        def fail(offset, count):
            raise RuntimeError("callback failed")

        frames.offer(INPUT_ECHO, "first", 2, lambda offset, count: calls.append((offset, count)))
        frames.note_token()
        frames.offer(PREFETCH, "failure", 1, fail)
        frames.offer(PREFETCH, "tail", 4, lambda offset, count: calls.append((offset, count)))
        with self.assertRaisesRegex(RuntimeError, "callback failed"):
            frames.run_frame()
        self.assertEqual(frames.attempts, 1)
        self.assertEqual(list(frames.frame_ops), [3])
        self.assertEqual(list(frames.frame_patches), [1])
        self.assertEqual(frames.run_frame(), 2)
        self.assertEqual(frames.run_frame(), 0)
        clock.advance(frames.period_ns)
        self.assertEqual(frames.run_frame(), 2)
        self.assertEqual(calls, [(0, 2), (0, 2), (2, 2)])

    def test_retirement_keeps_one_integer_for_all_closed_epochs(self):
        frames = FrameScheduler(clock=VirtualClock())
        for _ in range(10_000):
            frames.stop()
            frames.resume()
        self.assertNotIn("_retired", vars(frames))
        self.assertIs(type(frames._retired_up_to), int)
        self.assertEqual(frames._retired_up_to, 10_000)
        for epoch in (1, 5000, 10_000):
            self.assertTrue(frames.retired(epoch))
            self.assertFalse(frames.note_token(epoch=epoch))
        self.assertFalse(frames.retired(0))
        self.assertFalse(frames.retired(10_001))
        self.assertTrue(frames.note_token(epoch=10_001))


class BoundaryTests(unittest.TestCase):
    def test_first_continuation_must_advance_past_after(self):
        call = Mock(return_value={"code": "ok", "runs": [{"run_id": "a"}], "next_after": "a"})
        answer = list_all_runs(call, {"after": "b"})
        self.assertEqual(answer, {"code": LIST_INCOMPLETE, "detail": "cursor_not_advancing:a", "pages": 1})
        call.assert_called_once_with("run.list", {"after": "b"})

    def test_dot_prefixed_folder_is_not_a_parent_component(self):
        root = os.path.abspath("root")
        cache = os.path.join(root, "..cache")
        self.assertEqual(layout._folders_below(root, cache), [cache])
        for path in (os.path.join(root, ".."), os.path.join(root, "..", "escape")):
            with self.subTest(path=path), self.assertRaises(InstallRefused) as caught:
                layout._folders_below(root, path)
            self.assertEqual(caught.exception.kind, "path_escapes")

    def test_unicode_separator_round_trips_in_a_unit(self):
        state = os.path.abspath("state\u2028folder")
        rendered = unit.render_unit(("/bin/python",), state)
        fields = unit.service_fields(rendered)
        escaped = state.replace("\\", "\\\\").replace("%", "%%")
        self.assertEqual(fields["Service.Environment"], f'"XDG_STATE_HOME={escaped}"')
        self.assertEqual(fields["Service.ExecStart"], "/bin/python")
        self.assertEqual(unit.service_fields("[Service]\nKey = \u2028value\u2028 \n"),
                         {"Service.Key": "\u2028value\u2028"})


if __name__ == "__main__":
    unittest.main()
