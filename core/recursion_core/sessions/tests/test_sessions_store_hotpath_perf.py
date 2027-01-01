"""Session ordering, snapshot isolation and allocation bounds on repeated reads."""

from __future__ import annotations

import json
import random
import tracemalloc
import unittest
from unittest.mock import patch

from recursion_core.sessions import store


def _peak(call):
    started = not tracemalloc.is_tracing()
    if started:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = call()
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if started:
            tracemalloc.stop()


class SessionReadTests(unittest.TestCase):
    def test_pages_match_full_scan_across_changes(self):
        rng = random.Random(671)
        sessions = store.SessionStore(max_terminal_sessions=5)
        names = [f"s-{i}" for i in range(48)] + ["a/b", "a\\b", "\u00e9", "e\u0301", "\U0001f600"]
        live = {}
        for _ in range(500):
            sid = rng.choice(names)
            if sid not in live:
                live[sid] = sessions.create_session(engine="codex", session_id=sid, thread_id="t-" + sid)
            elif live[sid].status == "ended" or rng.randrange(4) == 0:
                live[sid], _ = sessions.record_turn(sid, "resume")
            else:
                live[sid] = sessions.mark_session_status(sid, rng.choice(("idle", "active", "ended")))
            live = {key: rec for key, rec in live.items() if sessions.get_session(key) is not None}
            keys = sorted(live)
            for _ in range(10):
                after = rng.choice((None, rng.choice(keys)))
                status = rng.choice((None, "active", "idle", "ended"))
                limit = rng.choice((None, 1, 2, 5, 20, 1000))
                expected = [live[k] for k in keys if (after is None or k > after)
                            and (status is None or live[k].status == status)]
                cursor = expected[limit - 1].session_id if limit and len(expected) > limit else None
                page, actual = sessions.list_sessions(limit=limit, after=after, status=status)
                self.assertEqual((page, actual), (expected[:limit], cursor))
                page.clear()

    def test_evicted_cursor_and_reused_id_do_not_pin_old_records(self):
        sessions = store.SessionStore(max_terminal_sessions=1)
        for name in "cadb":
            sessions.create_session(session_id=name, engine="codex")
        sessions.mark_session_status("b", "ended")
        self.assertEqual(sessions.list_sessions(limit=2)[1], "b")
        sessions.mark_session_status("a", "ended")
        self.assertEqual([r.session_id for r in sessions.list_sessions(after="b")[0]], ["c", "d"])
        self.assertEqual([r.session_id for r in sessions.list_sessions()[0]], ["a", "c", "d"])
        fresh = sessions.create_session(session_id="b", engine="grok")
        self.assertIs(sessions.list_sessions(limit=1, status="active")[0][0], fresh)
        sessions.mark_session_status("d", "ended")
        sessions.mark_session_status("c", "ended")
        with self.assertRaises(store.SessionError) as caught:
            sessions.list_sessions(after="a")
        self.assertEqual(caught.exception.answer(), {"code": "request_invalid", "detail": "after_unknown"})

    def test_custom_status_comparisons_still_visit_the_rest_of_the_snapshot(self):
        class Status(str):
            __hash__ = str.__hash__

            def __eq__(self, other):
                if other == "idle":
                    raise ValueError("late comparison")
                return str.__eq__(self, other)

        sessions = store.SessionStore()
        for name in "abc":
            sessions.create_session(session_id=name, engine="codex")
        sessions.mark_session_status("c", "idle")
        with self.assertRaisesRegex(ValueError, "late comparison"):
            sessions.list_sessions(status=Status("active"), limit=1)
        for name in "ab":
            sessions.mark_session_status(name, "idle")
        sessions.mark_session_status("c", Status("active"))
        with self.assertRaisesRegex(ValueError, "late comparison"):
            sessions.list_sessions(status="idle", limit=1)

    def test_repeated_page_does_not_materialize_the_full_index(self):
        sessions = store.SessionStore()
        for i in range(2048):
            sessions.create_session(session_id=f"s{i:04}", thread_id=f"t{i}", engine="codex")

        def read():
            return sessions.list_sessions(limit=8, after="s1499", status="active")

        read()
        (page, cursor), peak = _peak(read)
        self.assertEqual([rec.session_id for rec in page], [f"s{i}" for i in range(1500, 1508)])
        self.assertEqual(cursor, "s1507")
        self.assertLess(peak, 8192)

    def test_prompt_byte_limits_and_ascii_peak(self):
        sessions = store.SessionStore()
        rec = sessions.create_session(session_id="s", engine="codex")
        prompt = "p" * store.MAX_MESSAGE_BYTES
        result, peak = _peak(lambda: sessions.preview_turn("s", prompt))
        self.assertIs(result, rec)
        self.assertLess(peak, len(prompt) // 4)
        for text, detail in ((prompt + "x", "prompt_too_large"), (prompt[:-1] + "\u00e9", "prompt_too_large"),
                             (prompt + "\ud800", "prompt")):
            with self.assertRaises(store.SessionError) as caught:
                sessions.preview_turn("s", text)
            self.assertEqual(caught.exception.detail, detail)
        self.assertIs(sessions.preview_turn("s", prompt[:-2] + "\u00e9"), rec)


class SessionWriteTests(unittest.TestCase):
    def test_ordered_metadata_overlay_and_independent_snapshots(self):
        sessions = store.SessionStore(clock=lambda: 7)
        initial = sessions.create_session(session_id="s", engine="codex", thread_id="t", tenant="project")
        user = {"files": ["a/../b"], "engine": "old", "last": 3}
        launch = {"engine": "new", "run": "r"}
        rec, answer = sessions.record_turn("s", "p", metadata=user, run_id="r", launch_metadata=launch)
        view = rec.to_dict()
        self.assertEqual(tuple(view), store.SessionRecord.__slots__)
        self.assertEqual(tuple(view.values()), (*rec._values()[:5], [answer], *rec._values()[6:]))
        self.assertEqual(json.dumps(answer["metadata"], separators=(",", ":")),
                         '{"files":["a/../b"],"engine":"new","last":3,"run":"r"}')
        for other in (user, answer["metadata"], view["turns"][0]["metadata"]):
            other["files"].append("changed")
        self.assertEqual(rec.turns[0]["metadata"]["files"], ["a/../b"])
        self.assertEqual(initial.turns, ())
        self.assertEqual(sessions.ancestor_lineage("r"), ("s", ["t", "s"]))

    def test_non_mapping_launch_metadata_does_not_commit_or_register_an_alias(self):
        sessions = store.SessionStore()
        initial = sessions.create_session(session_id="s", engine="codex")
        with self.assertRaises(TypeError):
            sessions.record_turn("s", "p", metadata={"key": 1}, launch_metadata=[("key", 2)], run_id="run")
        self.assertIs(sessions.get_session("s"), initial)
        self.assertEqual(sessions.ancestor_lineage("run"), (None, []))

    def test_histories_are_independent_and_keep_their_registration_limits(self):
        sessions = store.SessionStore()
        with patch.object(store, "MAX_THREAD_HISTORY", 2):
            for name in "ab":
                sessions.create_session(session_id=name, thread_id="t" + name, engine="codex")
        sessions.register_root_thread(root_run_id="c", thread_id="tc")
        for name in "acb":
            tid = "t" + name
            self.assertEqual(sessions.thread_messages(tid), [])
            sent = [sessions.send_message(thread_id=tid, from_agent_id=name, to_agent_id=name, body=str(i))
                    for i in range(3)]
            self.assertEqual(sessions.recv_messages(thread_id=tid, agent_id=name)[2], sent)
        for name in "abc":
            history = sessions.thread_messages("t" + name)
            self.assertEqual([m.seq for m in history], [1, 2, 3] if name == "c" else [2, 3])
            self.assertEqual({m.to_agent_id for m in history}, {name})
