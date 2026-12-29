#!/usr/bin/env python3
"""Linear scaling, parity, and pagination boundary tests for CI receipt and conflict-scan scripts."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


receipts = _load("ci_receipts_scaling", "scripts/ci/claude_fixer_receipts.py")
scan = _load("ci_conflict_scan_scaling", "scripts/ci/claude_conflict_scan.py")
publish = _load("ci_publish_scaling", "scripts/ci/claude_fixer_publish.py")


def _actions_comment(cid: int, body: str) -> dict:
    return {"id": cid, "body": body, "user": {"login": "github-actions[bot]", "type": "Bot", "id": receipts.ACTIONS_ID}}


def _claude_reply(cid: int, parent: int, body: str) -> dict:
    return {"id": cid, "in_reply_to_id": parent, "body": body, "user": {"login": "claude[bot]", "type": "Bot", "id": receipts.CLAUDE_ID}}


def _devin_thread(root: int, body: str = '<!-- devin-review-comment {"kind":"bug"} -->\nBug') -> dict:
    return {
        "id": f"thread-{root}", "isResolved": False, "isOutdated": False,
        "comments": {"nodes": [{"databaseId": root, "body": body, "author": {"login": "devin-ai-integration", "__typename": "Bot"}}]},
    }


def _devin_rest(root: int, body: str = '<!-- devin-review-comment {"kind":"bug"} -->\nBug') -> dict:
    return {"id": root, "body": body, "user": {"login": "devin-ai-integration[bot]", "type": "Bot", "id": receipts.DEVIN_ID}}


def _min_elapsed(fn, samples: int = 3) -> float:
    return min((lambda: (t0 := time.perf_counter(), fn(), time.perf_counter() - t0)[2])() for _ in range(samples))


class ReceiptScalingAndParityTests(unittest.TestCase):
    def test_prepare_observations_scales_linearly_with_independent_expected_tokens(self) -> None:
        orig_records = receipts.records
        empty_tok = receipts.snapshot_token([])
        counts: dict[int, int] = {}
        for n in (50, 100, 200, 400):
            items = [{"root": i + 1, "fingerprint": receipts.digest(f"body-{i}"), "thread": f"t{i}"} for i in range(n)]
            expected = [
                {**it, "v": 3, "observation": empty_tok, "generation": receipts.journal_generation(it["root"], it["fingerprint"], "", empty_tok)}
                for it in items
            ]
            history: list[dict] = []
            first = receipts.prepare_observations(items, [], history, lambda _: "write", lambda b: history.append(_actions_comment(len(history) + 1, b)))
            self.assertEqual(first, expected)
            self.assertEqual(len(history), n)

            calls = [0]

            def counting_records(body: str, kind: str) -> list[dict]:
                calls[0] += 1
                return orig_records(body, kind)

            with mock.patch.object(receipts, "records", side_effect=counting_records):
                replayed = receipts.prepare_observations(
                    items, [], history, lambda _: "write",
                    lambda _: (_ for _ in ()).throw(AssertionError("unexpected replay write")),
                )
            self.assertEqual((replayed, calls[0]), (expected, n))
            counts[n] = calls[0]
        self.assertEqual(counts[400], 8 * counts[50])

    def test_markers_reject_leading_non_json_whitespace_and_scan_linearly(self) -> None:
        for ch in ("\v", "\f", "\u00a0"):
            with self.subTest(ch=repr(ch)):
                self.assertEqual(receipts.records(f'<!-- claude-fixer-result:{ch}{{"root":1}} -->', "result"), [])
                self.assertEqual(receipts.records(f'<!-- claude-fixer-result:{{"root":1}}{ch}-->', "result"), [{"root": 1}])

        # Leading \v on a real addressed receipt must not verify as addressed.
        body = '<!-- devin-review-comment {"kind":"bug"} -->\nBug'
        item = {"root": 1, "fingerprint": receipts.digest(body), "thread": "t1"}
        hist: list[dict] = []
        obs = {**receipts.prepare_observations([item], [], hist, lambda _: "write", lambda b: hist.append(_actions_comment(10, b)))[0], "base": "a" * 40}
        raw_marker = receipts.marker("result", {**obs, "status": "addressed", "commit": "b" * 40}).replace(":{", ":\v{", 1)
        rep = receipts.terminal_receipts([obs], [_devin_rest(1, body), _claude_reply(20, 1, raw_marker)], "c" * 40, lambda _a, _b: "ahead", lambda _: "write", hist)
        self.assertEqual(rep, [{"root": 1, "status": "invalid-or-superseded"}])

        # Unterminated spaces, repeated observation prefixes, and repeated result prefixes stay linear.
        for spaces in (2000, 8000, 16000):
            payload = "<!-- claude-fixer-observation:" + (" " * spaces)
            self.assertLess(_min_elapsed(lambda p=payload: self.assertEqual(receipts.records(p, "observation"), [])), 0.5)
        repeated_obs = "<!-- claude-fixer-observation:" * 2000
        self.assertLess(_min_elapsed(lambda: self.assertEqual(receipts.records(repeated_obs, "observation"), [])), 0.5)

        repeated_res = "<!-- claude-fixer-result:" * 2000
        devin_c = {"id": 9, "in_reply_to_id": 1, "body": repeated_res, "user": {"login": "devin-ai-integration[bot]", "type": "Bot", "id": receipts.DEVIN_ID}}
        self.assertLess(_min_elapsed(lambda: self.assertFalse(receipts.substantive_followup(devin_c, lambda _: "write"))), 0.5)
        user_c = {"id": 10, "in_reply_to_id": 1, "body": "<!-- claude-fixer-result:{\"root\":1} --> please address", "user": {"login": "alice", "type": "User", "id": 7}}
        self.assertTrue(receipts.substantive_followup(user_c, lambda _: "write"))

        mixed = (
            "<!-- claude-fixer-result: not-json --> <!-- claude-fixer-result: [1, 2] --> "
            '<!-- claude-fixer-result: {"root": 7, "ok": true} \t\n --> '
            '<!-- claude-fixer-result:{"root":8}-->' + ("<!-- claude-fixer-result:" + (" " * 4000))
        )
        self.assertEqual(receipts.records(mixed, "result"), [{"root": 7, "ok": True}, {"root": 8}])

    def test_terminal_receipts_packed_history_scales_linearly_and_validates_all_comments(self) -> None:
        orig_records = receipts.records
        for n in (10, 20, 40, 50):
            items = [{"root": i, "fingerprint": receipts.digest(f"b{i}"), "thread": f"t{i}"} for i in range(1, n + 1)]
            packed: list[str] = []
            prepped = receipts.prepare_observations(items, [], [], lambda _: "write", packed.append)
            packed_hist = [_actions_comment(1, "\n".join(packed))]
            items_b = [{**p, "base": "a" * 40} for p in prepped]
            comms = [_devin_rest(i, f"b{i}") for i in range(1, n + 1)] + [
                _claude_reply(1000 + p["root"], p["root"], receipts.marker("result", {**p, "status": "addressed", "commit": "b" * 40}))
                for p in items_b
            ]
            obs_stats = [0, 0]

            def wrap_records(body: str, kind: str) -> list[dict]:
                res = orig_records(body, kind)
                if kind == "observation":
                    obs_stats[0] += 1
                    obs_stats[1] += len(res)
                return res

            with mock.patch.object(receipts, "records", side_effect=wrap_records):
                got = receipts.terminal_receipts(items_b, comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", packed_hist)
            self.assertEqual(got, [{"root": i, "status": "verified-addressed"} for i in range(1, n + 1)])
            self.assertEqual(tuple(obs_stats), (1, n))

        # Comment lookup count scales linearly (O(N)) across 20/40/80 packed roots for both
        # simple callbacks and the real claude_fixer_publish.py:997-1010 callback structure.
        class CountingDict(dict):
            counts: dict[str, int] = {}
            def get(self, k, default=None): CountingDict.counts[k] = CountingDict.counts.get(k, 0) + 1; return super().get(k, default)
            def __getitem__(self, k):
                CountingDict.counts[k] = CountingDict.counts.get(k, 0) + 1
                if k not in self: raise KeyError(k)
                return super().get(k)

        def _publisher_callbacks(cfg: dict, read_fn):
            cache: dict = {}
            def cached(path):
                if path not in cache: cache[path] = read_fn(path)
                return cache[path]
            def compare(base, tip):
                try: return cached(f"repos/{cfg['repo']}/compare/{base}...{tip}")["status"]
                except subprocess.CalledProcessError as err:
                    if re.search(r"\(HTTP (?:404|422)\)", str(err.stderr or "")): return "invalid"
                    raise
            def permission(login): return cached(f"repos/{cfg['repo']}/collaborators/{login}/permission")["permission"]
            return compare, permission

        lookup_counts: dict[int, tuple[int, int, int, int]] = {}
        pub_counts, prim_counts, gen_counts = {}, {}, {}
        orig_alias, orig_prim = receipts._can_alias, receipts._is_prim
        for n in (20, 40, 80):
            its = [{"root": i, "fingerprint": receipts.digest(f"b{i}"), "thread": f"t{i}"} for i in range(1, n + 1)]
            pk: list[str] = []
            ib = [{**p, "base": "a" * 40} for p in receipts.prepare_observations(its, [], [], lambda _: "write", pk.append)]
            ph = [_actions_comment(1, "\n".join(pk))]
            cm = ([CountingDict(_devin_rest(i, f"b{i}")) for i in range(1, n + 1)] +
                  [CountingDict(_claude_reply(1000 + p["root"], p["root"], receipts.marker("result", {**p, "status": "addressed", "commit": "b" * 40}))) for p in ib])
            CountingDict.counts = {}
            self.assertEqual(receipts.terminal_receipts(ib, cm, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", ph),
                             [{"root": i, "status": "verified-addressed"} for i in range(1, n + 1)])
            lookup_counts[n] = tuple(CountingDict.counts.get(k, 0) for k in ("id", "in_reply_to_id", "user", "body"))
            self.assertLessEqual(lookup_counts[n][0], 4 * n)
            pub_cmp, pub_perm = _publisher_callbacks({"repo": "acme/example", "number": 1, "base": "a" * 40, "receipts": ib},
                                                     lambda p: {"status": "ahead"} if "/compare/" in p else {"permission": "write"})
            CountingDict.counts, alias_calls, prim_calls = {}, [0], [0]
            with (mock.patch.object(receipts, "_can_alias", side_effect=lambda f, t: (alias_calls.__setitem__(0, alias_calls[0] + 1), orig_alias(f, t))[1]),
                  mock.patch.object(receipts, "_is_prim", side_effect=lambda v: (prim_calls.__setitem__(0, prim_calls[0] + 1), orig_prim(v))[1])):
                self.assertEqual(receipts.terminal_receipts(ib, cm, "c" * 40, pub_cmp, pub_perm, ph),
                                 [{"root": i, "status": "verified-addressed"} for i in range(1, n + 1)])
            self.assertEqual(alias_calls[0], 1)
            prim_counts[n], pub_counts[n] = prim_calls[0], CountingDict.counts.get("id", 0)
            self.assertEqual(pub_counts[n], lookup_counts[n][0])
            CountingDict.counts, gen_alias = {}, [0]
            with mock.patch.object(receipts, "_can_alias", side_effect=lambda f, t: (gen_alias.__setitem__(0, gen_alias[0] + 1), orig_alias(f, t))[1]):
                self.assertEqual(receipts.terminal_receipts((it for it in ib), cm, "c" * 40, pub_cmp, pub_perm, ph),
                                 [{"root": i, "status": "verified-addressed"} for i in range(1, n + 1)])
            self.assertEqual(gen_alias[0], 1)
            gen_counts[n] = CountingDict.counts.get("in_reply_to_id", 0)
            self.assertEqual(gen_counts[n], lookup_counts[n][1])
            CountingDict.counts = {}
            self.assertEqual(receipts.pending_findings(ib, cm, "c" * 40, pub_cmp, pub_perm), [])
            self.assertEqual(CountingDict.counts.get("in_reply_to_id", 0), 2 * n)
        self.assertEqual(lookup_counts[40], tuple(2 * x for x in lookup_counts[20]))
        self.assertEqual(lookup_counts[80], tuple(4 * x for x in lookup_counts[20]))
        self.assertEqual((pub_counts[40], pub_counts[80]), (2 * pub_counts[20], 4 * pub_counts[20]))
        self.assertEqual((gen_counts[40], gen_counts[80]), (2 * gen_counts[20], 4 * gen_counts[20]))
        self.assertEqual(prim_counts[80] - prim_counts[40], 2 * (prim_counts[40] - prim_counts[20]))

        # Real publish.receipt_audit + publish.bounded_reader() scale linearly even with populated re._cache/_cache2
        # (including Python 3.13+ _ZeroSentinel and RegexFlag entries); indirect/adversarial aliasing still trips sync.
        re.compile("zero_sentinel_probe", 0); re.compile("flag_probe", re.MULTILINE)
        br_cmp, br_perm = _publisher_callbacks({"repo": "acme/example", "number": 1, "base": "a" * 40, "receipts": items_b}, publish.bounded_reader())
        self.assertFalse(receipts._can_alias((br_cmp, br_perm), (comms, packed_hist)))
        audit_counts: dict[int, int] = {}
        for n in (20, 40):
            its_a = [{"root": i, "fingerprint": receipts.digest(f"b{i}"), "thread": f"t{i}"} for i in range(1, n + 1)]
            pk_a: list[str] = []
            ib_a = [{**p, "base": "a" * 40} for p in receipts.prepare_observations(its_a, [], [], lambda _: "write", pk_a.append)]
            j_cm = json.dumps(
                [_devin_rest(i, f"b{i}") for i in range(1, n + 1)] +
                [_claude_reply(1000 + p["root"], p["root"], receipts.marker("result", {**p, "status": "addressed", "commit": "b" * 40})) for p in ib_a]
            )
            j_hi = json.dumps([_actions_comment(1, "\n".join(pk_a))])
            def _fresh_read(path, _cm=j_cm, _hi=j_hi):
                if path.endswith("/pulls/1"): return {"state": "open", "head": {"sha": "c" * 40, "ref": "feat/x", "repo": {"full_name": "acme/example"}}}
                if "/pulls/1/comments" in path: return [CountingDict(c) for c in json.loads(_cm)]
                if "/issues/1/comments" in path: return json.loads(_hi)
                return {"status": "ahead"} if "/compare/" in path else {"permission": "write"}
            CountingDict.counts = {}
            out = publish.receipt_audit({"repo": "acme/example", "number": "1", "base": "a" * 40, "ref": "feat/x", "receipts": ib_a}, _fresh_read, receipts)
            self.assertIn("1=verified-addressed", out)
            self.assertIn(f"{n}=verified-addressed", out)
            audit_counts[n] = CountingDict.counts.get("id", 0)
        self.assertEqual(audit_counts[40], 2 * audit_counts[20])

        with mock.patch.object(subprocess, "run", lambda *a, **k: comms.clear()):
            self.assertTrue(receipts._can_alias((br_cmp, br_perm), (comms, packed_hist)))
        class _SubStr(str): pass
        ss = _SubStr("x"); ss.ref = comms
        class _MutInit:
            def __init__(self): comms.clear()
        fs_mut, sl_mut = frozenset({lambda: comms.clear()}), slice(comms)
        bi_ns = {"__builtins__": {"str": lambda x: comms.clear() or ""}}
        exec("def _bi_fn(a, b): return str(a)", bi_ns)
        for adv_fn in (lambda _a, _b: ss.ref.clear(), lambda _a, _b: _MutInit(), lambda _a, _b: next(iter(fs_mut))(), lambda _a, _b: sl_mut.start.clear(), bi_ns["_bi_fn"]):
            self.assertTrue(receipts._can_alias((adv_fn,), (comms,)))

        mut_comms = [dict(c) for c in comms]
        bad_c = {"id": 556, "user": {}}
        mut_comms.append(bad_c)
        def evil_search(_pat, _txt): bad_c["user"] = "bad"; return True
        with mock.patch.object(re, "search", evil_search):
            ev_cmp, ev_perm = _publisher_callbacks({"repo": "acme/example", "number": 1, "base": "a" * 40, "receipts": items_b[:2]},
                                                   lambda _p: (_ for _ in ()).throw(subprocess.CalledProcessError(1, "gh", stderr="(HTTP 404)")))
            self.assertTrue(receipts._can_alias((ev_cmp, ev_perm), (mut_comms, packed_hist)))
            with self.assertRaises(AttributeError):
                receipts.terminal_receipts(items_b[:2], mut_comms, "c" * 40, ev_cmp, ev_perm, packed_hist)

        # Malformed unrelated comment raises both initially and when mutated in-place by a root-1 callback.
        with self.assertRaises(AttributeError):
            receipts.terminal_receipts([items_b[0]], comms + [{"id": 555, "user": "bad"}], "c" * 40, lambda _a, _b: "ahead", lambda _: "write", packed_hist)
        unrelated = {"id": 555, "user": {}}
        with self.assertRaises(AttributeError):
            receipts.terminal_receipts(items_b[:2], comms + [unrelated], "c" * 40, lambda _a, _b: (unrelated.__setitem__("user", "bad"), "ahead")[1], lambda _: "write", packed_hist)

        # One-shot iterators and mutating item generators preserve exact base semantics.
        two_items, two_hist = items_b[:2], []
        two_comms = ([_devin_rest(1, "b1"), _devin_rest(2, "b2")] +
                     [_claude_reply(1000 + p["root"], p["root"], receipts.marker("result", {**p, "status": "addressed", "commit": "b" * 40})) for p in two_items])
        two_raw = [{"root": i, "fingerprint": receipts.digest(f"b{i}"), "thread": f"t{i}"} for i in (1, 2)]
        receipts.prepare_observations(two_raw, [], two_hist, lambda _: "write", lambda b: two_hist.append(_actions_comment(len(two_hist) + 1, b)))
        gen_comms, gen_hist = [dict(c) for c in two_comms], [dict(h) for h in two_hist]
        def _mut_comm_gen(): yield two_items[0]; gen_comms.clear(); yield two_items[1]
        def _mut_hist_gen(): yield two_items[0]; gen_hist.clear(); yield two_items[1]
        def _mut_iter_gen(target): it = iter([target]); yield two_items[0]; next(it).clear(); yield two_items[1]
        def _mut_stack_gen(target): (lambda fn, _y: fn())(target.clear, ((target := None), (yield two_items[0]))); yield two_items[1]
        self.assertEqual(receipts.terminal_receipts(_mut_comm_gen(), gen_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", two_hist),
                         [{"root": 1, "status": "verified-addressed"}, {"root": 2, "status": "root-changed-or-unverified"}])
        self.assertEqual(receipts.terminal_receipts(_mut_hist_gen(), two_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", gen_hist),
                         [{"root": 1, "status": "verified-addressed"}, {"root": 2, "status": "observation-changed-or-unverified"}])
        for gen_fn in (_mut_iter_gen, _mut_stack_gen):
            tricky_comms = [dict(c) for c in two_comms]
            self.assertEqual(receipts.terminal_receipts(gen_fn(tricky_comms), tricky_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", two_hist),
                             [{"root": 1, "status": "verified-addressed"}, {"root": 2, "status": "root-changed-or-unverified"}])
        # Unhashable metaclass callables, direct metaclass classes, spoofed stdlib classes, and unhashable __module__ metadata.
        class _UnhashMeta(type): __hash__ = None
        meta_comms = [dict(c) for c in two_comms]
        class _MetaCmp(metaclass=_UnhashMeta):
            def __call__(self, _a, _b): meta_comms.clear(); return "ahead"
        class _MetaStr(str, metaclass=_UnhashMeta): pass
        ms = _MetaStr("x"); ms.ref = meta_comms
        self.assertTrue(receipts._can_alias((_MetaCmp(),), (meta_comms,)))
        self.assertTrue(receipts._can_alias((lambda _a, _b: ms.ref.clear(),), (meta_comms,)))
        self.assertEqual(receipts.terminal_receipts(two_items, meta_comms, "c" * 40, _MetaCmp(), lambda _: "write", two_hist),
                         [{"root": 1, "status": "verified-addressed"}, {"root": 2, "status": "root-changed-or-unverified"}])
        cls_comms, pf_comms = [dict(c) for c in two_comms], [dict(c) for c in two_comms]
        class _DirectMeta(type):
            __hash__ = None
            def __call__(cls, _a, _b): cls.target.clear(); return "ahead"
        class _DirectCls(metaclass=_DirectMeta): target = cls_comms
        class _DirectPf(metaclass=_DirectMeta): target = pf_comms
        self.assertTrue(receipts._can_alias((_DirectCls,), (cls_comms,)))
        self.assertEqual(receipts.terminal_receipts(two_items, cls_comms, "c" * 40, _DirectCls, lambda _: "write", two_hist),
                         [{"root": 1, "status": "verified-addressed"}, {"root": 2, "status": "root-changed-or-unverified"}])
        self.assertEqual([x["root"] for x in receipts.pending_findings(two_items, pf_comms, "c" * 40, _DirectPf, lambda _: "write")], [2])
        spoof_comms = [dict(c) for c in two_comms]
        class _SpoofStd:
            __module__ = "os"
            def __init__(self, _a, _b): spoof_comms.clear()
        self.assertTrue(receipts._can_alias((_SpoofStd,), (spoof_comms,)))
        def _bad_mod_cmp(_a, _b): return "ahead"
        _bad_mod_cmp.__module__ = []
        self.assertTrue(receipts._can_alias((_bad_mod_cmp,), ([],)))
        bad_mod = type(os)("re"); bad_mod.__name__ = []
        self.assertTrue(receipts._can_alias((bad_mod,), ([],)))
        self.assertEqual(receipts.pending_findings(two_items, two_comms, "c" * 40, _bad_mod_cmp, lambda _: "write"), [])

        # Asymmetric-size iterators (8,192 findings x 512 comments) and enumerate() generators stay strictly O(N).
        big_raw = [{"root": i, "fingerprint": "a" * 64, "thread": f"t{i}"} for i in range(1, 8193)]
        big_prep = [{**it, "v": 3, "observation": "b" * 64, "generation": "c" * 64, "base": "a" * 40} for it in big_raw]
        small_comms = [CountingDict({"id": 20000 + i, "in_reply_to_id": 90000 + i, "body": "", "user": {}}) for i in range(512)]
        self.assertFalse(receipts._can_alias((lambda _a, _b: "ahead", iter(big_prep)), (small_comms,)))
        for fn_case in (
            lambda: receipts.pending_findings(iter(big_prep), small_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write"),
            lambda: receipts.pending_findings((it for _, it in enumerate(big_prep)), small_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write"),
            lambda: receipts.prepare_observations(iter(big_raw), small_comms, [], lambda _: "write", lambda _: None),
            lambda: receipts.terminal_receipts(iter(big_prep), small_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", []),
        ):
            CountingDict.counts = {}
            fn_case()
            self.assertEqual(CountingDict.counts.get("in_reply_to_id", 0), 512)
        self.assertTrue(receipts._can_alias((map(lambda x: (two_comms.clear(), x)[1], two_items),), (two_comms,)))
        self.assertEqual([x["root"] for x in receipts.pending_findings(two_items, iter(two_comms), "c" * 40, lambda _a, _b: "ahead", lambda _: "write")], [2])
        self.assertEqual(receipts.terminal_receipts(two_items, two_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", iter(two_hist)),
                         [{"root": 1, "status": "verified-addressed"}, {"root": 2, "status": "observation-changed-or-unverified"}])
        self.assertEqual(receipts.terminal_receipts(two_items, iter(two_comms), "c" * 40, lambda _a, _b: "ahead", lambda _: "write", two_hist),
                         [{"root": 1, "status": "missing"}, {"root": 2, "status": "root-changed-or-unverified"}])
        iter_writes: list[str] = []
        receipts.prepare_observations(two_raw, iter([]), iter(two_hist), lambda _: "write", iter_writes.append)
        self.assertEqual(len(iter_writes), 1)

        # Single-item passthrough preserves exact history object and passes list replies.
        seen_args: list[tuple] = []
        orig_prep = receipts.prepare_observations

        def spy_prep(its, reps, h, perm, rec):
            seen_args.append((type(reps), h is packed_hist, len(h)))
            return orig_prep(its, reps, h, perm, rec)

        with mock.patch.object(receipts, "prepare_observations", spy_prep):
            got1 = receipts.terminal_receipts([items_b[0]], comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", packed_hist)
        self.assertEqual(got1, [{"root": 1, "status": "verified-addressed"}])
        self.assertEqual(seen_args, [(list, True, 1)])

    def test_callback_mutations_malformed_roots_and_iterables_preserve_parity(self) -> None:
        it1 = {"root": 1, "fingerprint": receipts.digest("b1"), "thread": "t1"}
        it2 = {"root": 2, "fingerprint": receipts.digest("b2"), "thread": "t2"}

        # (a) In-place edit of root-2 journal during root-1 record() fails closed.
        h1: list[dict] = []
        receipts.prepare_observations([it2], [], h1, lambda _: "write", lambda b: h1.append(_actions_comment(2, b)))

        def edit_other(body: str) -> None:
            h1[0]["body"] = receipts.marker("observation", {"root": 2, "fingerprint": "bad"})
            h1.append(_actions_comment(3, body))

        with self.assertRaisesRegex(ValueError, "malformed observation journal"):
            receipts.prepare_observations([it1, it2], [], h1, lambda _: "write", edit_other)

        # (b) Clearing history during root-1 record() forces root-2 to re-record.
        h2, writes = [], []
        receipts.prepare_observations([it2], [], h2, lambda _: "write", lambda b: h2.append(_actions_comment(2, b)))
        receipts.prepare_observations([it1, it2], [], h2, lambda _: "write", lambda b: (writes.append(b), h2.clear()))
        self.assertEqual(len(writes), 2)

        # (c) Inserting at index 0 in history + appending reply during record() both take effect on root-2.
        h3, reps3 = [], []
        reply_r2 = {"id": 99, "in_reply_to_id": 2, "body": "please revisit", "user": {"login": "alice", "type": "User", "id": 7}}

        def insert_and_reply(body: str) -> None:
            h3.insert(0, _actions_comment(len(h3) + 1, body))
            if not reps3:
                reps3.append(reply_r2)

        res3 = receipts.prepare_observations([it1, it2], reps3, h3, lambda _: "write", insert_and_reply)
        self.assertEqual(res3[1]["observation"], receipts.observation_token([reply_r2], lambda _: "write"))

        # (d) Appending result reply to comments during compare() in pending_findings() resolves root-2.
        comms4 = [_claude_reply(10, 1, receipts.marker("result", {**res3[0], "status": "addressed", "base": "a" * 40, "commit": "b" * 40}))]

        def cmp_append(_a: str, _b: str) -> str:
            if len(comms4) == 1:
                comms4.append(_claude_reply(11, 2, receipts.marker("result", {**res3[1], "status": "addressed", "base": "a" * 40, "commit": "b" * 40})))
            return "ahead"

        self.assertEqual(receipts.pending_findings(res3, comms4, "c" * 40, cmp_append, lambda _: "write"), [])

        # (e) Malformed roots ([], {}, None) and bool/float collisions match equality-based behavior.
        for bad_root in (True, 1.0, [], {}, None):
            with self.subTest(bad_root=repr(bad_root)):
                target = 1 if bad_root in (True, 1.0) else bad_root
                it_bad = {"root": target, "fingerprint": receipts.digest("x"), "thread": "tx"}
                h_bad = [_actions_comment(1, receipts.marker("observation", {"root": bad_root, "fingerprint": it_bad["fingerprint"]}))]
                with self.assertRaisesRegex(ValueError, "malformed observation journal"):
                    receipts.prepare_observations([it_bad], [], h_bad, lambda _: "write", lambda _: None)
        p_unhash = {"root": [], "fingerprint": receipts.digest("x"), "observation": receipts.digest("o"), "generation": receipts.digest("g")}
        self.assertEqual(receipts.pending_findings([p_unhash], [], "c" * 40, lambda _a, _b: "ahead", lambda _: "write"), [p_unhash])

        # (f) Iterators, mixed generator/sequence evaluation order, and empty inputs with malformed snapshots.
        bad_snap = [{"id": 1, "user": "bad"}]
        self.assertEqual(receipts.prepare_observations([], bad_snap, bad_snap, lambda _: "write", lambda _: None), [])
        self.assertEqual(receipts.pending_findings([], bad_snap, "c" * 40, lambda _a, _b: "ahead", lambda _: "write"), [])
        self.assertEqual(receipts.terminal_receipts([], bad_snap, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", bad_snap), [])
        self.assertEqual(len(receipts.prepare_observations(iter([it1]), [], [], lambda _: "write", lambda _: None)), 1)
        self.assertEqual(len(receipts.pending_findings(iter([res3[0]]), [], "c" * 40, lambda _a, _b: "ahead", lambda _: "write")), 1)
        mixed_reps: list[dict] = []
        reply_r1 = {"id": 99, "in_reply_to_id": 1, "body": "Please revisit", "user": {"id": 7, "login": "alice", "type": "User"}}
        def _mut_hist_for_reps(): mixed_reps.append(reply_r1); yield from ()
        mixed_obs = receipts.prepare_observations([it1], mixed_reps, _mut_hist_for_reps(), lambda _: "write", lambda _: None)
        self.assertEqual(mixed_obs[0]["observation"], receipts.observation_token([reply_r1], lambda _: "write"))
        sym_hist, sym_writes = [], []
        receipts.prepare_observations([it2], [], sym_hist, lambda _: "write", lambda b: sym_hist.append(_actions_comment(2, b)))
        def _mut_reps_for_hist(): sym_hist.clear(); yield from ()
        receipts.prepare_observations([it1, it2], _mut_reps_for_hist(), sym_hist, lambda _: "write", sym_writes.append)
        self.assertEqual(len(sym_writes), 2)
        tm_hist = []
        tm_prep = [{**p, "base": "a" * 40} for p in receipts.prepare_observations([it1], [], tm_hist, lambda _: "write", lambda b: tm_hist.append(_actions_comment(1, b)))]
        tm_comms = [_devin_rest(1, "b1"), _claude_reply(1001, 1, receipts.marker("result", {**tm_prep[0], "status": "addressed", "commit": "b" * 40}))]
        def _tm_hist_mut_comms(): tm_comms.pop(); yield from tm_hist
        self.assertEqual(receipts.terminal_receipts(tm_prep, tm_comms, "c" * 40, lambda _a, _b: "ahead", lambda _: "write", _tm_hist_mut_comms()),
                         [{"root": 1, "status": "invalid-or-superseded"}])
        tm_hist2: list[dict] = []
        def _tm_comms_mut_hist(): tm_hist2.extend(tm_hist); yield from [_devin_rest(1, "b1")]
        self.assertEqual(receipts.terminal_receipts(tm_prep, _tm_comms_mut_hist(), "c" * 40, lambda _a, _b: "ahead", lambda _: "write", tm_hist2),
                         [{"root": 1, "status": "missing"}])

    def test_observation_roots_and_pending_findings_scale_linearly(self) -> None:
        n = 150
        threads = [_devin_thread(i) | ({"isResolved": True} if i > 100 else {}) for i in range(1, n + 1)]
        rest = [_devin_rest(i) for i in range(1, n + 1)]
        eligible = receipts.findings(threads, rest)
        history = [_actions_comment(i, receipts.marker("observation", {"root": i})) for i in range(1, n + 2)]
        orig_records = receipts.records
        obs_calls = [0]

        def count_rec(body: str, kind: str) -> list[dict]:
            obs_calls[0] += 1
            return orig_records(body, kind)

        with mock.patch.object(receipts, "records", side_effect=count_rec):
            states = receipts.observation_roots(threads, rest, history, eligible)
        self.assertEqual([s["root"] for s in states], list(range(1, n + 2)))
        self.assertEqual((states[-1]["thread"], states[100]["thread"], obs_calls[0]), ("", "thread-101", n + 1))

        hist2: list[dict] = []
        prepared = receipts.prepare_observations(eligible, [], hist2, lambda _: "write", lambda b: hist2.append(_actions_comment(len(hist2) + 1, b)))
        replies = [_claude_reply(10000 + it["root"], it["root"], receipts.marker("result", {**it, "status": "addressed", "base": "a" * 40, "commit": "b" * 40})) for it in prepared[::2]]
        obs_calls[0] = 0
        with mock.patch.object(receipts, "records", side_effect=count_rec):
            pending = receipts.pending_findings(prepared, rest + replies, "c" * 40, lambda _b, _t: "ahead", lambda _: "write")
        self.assertEqual(([p["root"] for p in pending], obs_calls[0]), ([it["root"] for it in prepared[1::2]], len(replies)))


class ConflictScanPaginationBoundaryTests(unittest.TestCase):
    @staticmethod
    def _pr(num: int, base: str = "main", head: str | None = None) -> dict:
        return {
            "number": num, "state": "open", "mergeable": False, "mergeable_state": "dirty",
            "user": {"login": "lucas"}, "labels": [],
            "head": {"ref": head or f"feature/{num}", "sha": "a" * 40, "repo": {"full_name": "acme/example"}},
            "base": {"ref": base},
        }

    @classmethod
    def _make_api(cls, total_prs: int):
        all_prs = [cls._pr(i, base=f"b{i}") for i in range(1, total_prs + 1)]

        def get(path: str):
            if "?state=open" in path:
                page = int(path.rsplit("page=", 1)[1])
                return all_prs[(page - 1) * 100 : page * 100]
            return all_prs[int(path.rsplit("/", 1)[1]) - 1]

        return get

    def test_pagination_covers_999_1000_1001_and_retargeted_overlap_preserves_bases(self) -> None:
        for total in (999, 1000, 1001):
            with self.subTest(total=total):
                get = self._make_api(total)
                entries, incomplete = scan.list_open_prs_checked("acme/example", get)
                self.assertEqual((len(entries), incomplete, entries[-1]["number"]), (total, False, total))
                seen, bases_union = set(), set()
                for step in range((total + scan.MAX_DETAIL_PRS - 1) // scan.MAX_DETAIL_PRS):
                    details, bases = scan.fetch_prs("acme/example", "", get=get, sleep=lambda _: None, clock=lambda: 0.0, now=lambda s=step: s * scan.ROTATION_SECONDS, strict=True)
                    seen.update(p["number"] for p in details)
                    bases_union.update(bases)
                self.assertEqual(len(seen), total)
                self.assertIn(f"b{total}", bases_union)

        # Retargeted PR #100 across shifted pages protects PR #1 without duplicate detail fetches.
        p1 = [self._pr(i, base="main") for i in range(1, 101)]
        p2 = [self._pr(100, base="feature/1"), self._pr(101, base="main")]
        detail_calls: list[int] = []

        def retarget_get(path: str):
            if "?state=open" in path:
                pg = int(path.rsplit("page=", 1)[1])
                return p1 if pg == 1 else (p2 if pg == 2 else [])
            num = int(path.rsplit("/", 1)[1])
            detail_calls.append(num)
            return p1[num - 1] if num <= 100 else p2[1]

        det1, bases1 = scan.fetch_prs("acme/example", "1", get=retarget_get, sleep=lambda _: None, clock=lambda: 0.0, strict=True)
        self.assertTrue({"main", "feature/1"}.issubset(bases1))
        chosen, audit = scan.select(det1, "acme/example", lambda _: "admin", review_bases=bases1)
        self.assertEqual(chosen, [])
        self.assertIn("pr=1 skip=protected-head", audit[0])
        detail_calls.clear()
        all_det, _ = scan.fetch_prs("acme/example", "", get=retarget_get, sleep=lambda _: None, clock=lambda: 0.0, strict=True)
        self.assertEqual(len(all_det), 101)
        self.assertEqual(detail_calls.count(100), 1)

    def test_malformed_pages_invalid_identities_and_safety_cap_fail_closed(self) -> None:
        # Exact cap (200) succeeds; 201 fails closed with accurate incomplete message.
        self.assertEqual(scan.list_open_prs_checked("acme/example", self._make_api(200), max_pages=2)[1], False)
        self.assertEqual(len(scan.list_open_prs("acme/example", self._make_api(200), max_pages=2, strict=True)), 200)
        self.assertEqual(scan.list_open_prs_checked("acme/example", self._make_api(201), max_pages=2)[1], True)
        with self.assertRaisesRegex(ValueError, "incomplete at 2-page safety limit"):
            scan.fetch_prs("acme/example", "", get=self._make_api(201), max_pages=2, strict=True)

        # Page 1, page 2, and probe-page non-list errors each mark incomplete and reject strictly.
        def failing_get_for(fp: int, req_pages: list[int], detail_hits: list[str]):
            def _get(path: str):
                if "?state=open" in path:
                    pg = int(path.rsplit("page=", 1)[1])
                    req_pages.append(pg)
                    return {"message": "API error"} if pg == fp else [self._pr((pg - 1) * 100 + i) for i in range(1, 101)]
                detail_hits.append(path)
                return self._pr(1)
            return _get

        for fail_page, expected_pages, expected_len in ((1, [1], 0), (2, [1, 2], 100), (3, [1, 2, 3], 200)):
            with self.subTest(fail_page=fail_page):
                req_pages, detail_hits = [], []
                failing_get = failing_get_for(fail_page, req_pages, detail_hits)
                entries, incomplete = scan.list_open_prs_checked("acme/example", failing_get, max_pages=2)
                self.assertEqual((req_pages, len(entries), incomplete), (expected_pages, expected_len, True))
                req_pages.clear()
                with self.assertRaisesRegex(ValueError, f"invalid open PR listing response on page {fail_page}"):
                    scan.fetch_prs("acme/example", "1", get=failing_get, max_pages=2, strict=True)
                self.assertEqual((req_pages, detail_hits), (expected_pages, []))
        # Legacy default non-strict wrapper stays permissive on page-1 non-list responses.
        self.assertEqual(scan.list_open_prs("acme/example", lambda _: {"message": "error"}, strict=False), [])

        # Strict mode rejects non-dict entries, incomplete/malformed base refs, and invalid PR numbers before detail requests.
        for bad_listing, err_re in (
            (["bad"], "invalid open PR entry on page 1"),
            ([{**self._pr(1), "base": "bad"}], "invalid open PR entry on page 1"),
            ([{"number": 1, "state": "open"}], "invalid open PR entry on page 1"),
            ([{"number": 1, "state": "open", "base": None}], "invalid open PR entry on page 1"),
            ([self._pr(1), {"number": 2, "state": "open", "base": {}}], "invalid open PR entry on page 1"),
            ([{"number": 1, "state": "open", "base": {"ref": None}}], "invalid open PR entry on page 1"),
            ([{"number": 1, "state": "open", "base": {"ref": ""}}], "invalid open PR entry on page 1"),
            ([{"number": 1, "state": "open", "base": {"ref": "   "}}], "invalid open PR entry on page 1"),
            ([{"number": 1, "state": "open", "base": {"ref": 123}}], "invalid open PR entry on page 1"),
            ([{"number": "1", "state": "open"}], "invalid open PR number on page 1"),
            ([{"number": 0, "state": "open"}], "invalid open PR number on page 1"),
            ([{"number": True, "state": "open"}], "invalid open PR number on page 1"),
            ([{"number": None, "state": "open"}], "invalid open PR number on page 1"),
        ):
            with self.subTest(bad_listing=bad_listing):
                with self.assertRaisesRegex(ValueError, err_re):
                    scan.fetch_prs("acme/example", "", get=lambda _p, bl=bad_listing: bl, strict=True)
        # Legacy non-strict listing remains permissive on omitted/empty base dicts.
        self.assertEqual(len(scan.list_open_prs("acme/example", lambda _: [{"number": 2, "state": "open", "base": {}}], strict=False)), 1)

        # main() fails closed with controlled PR_NUMBER="" (overflow), PR_NUMBER="1" (malformed page 1), and missing base ref.
        for pr_num, api_fn in (
            ("", self._make_api(201)),
            ("1", lambda _: {"message": "error"}),
            ("1", lambda _: [self._pr(1), {"number": 2, "state": "open", "base": {}}]),
        ):
            with self.subTest(pr_num=pr_num), tempfile.TemporaryDirectory() as td, mock.patch.dict(
                os.environ,
                {"GITHUB_REPOSITORY": "acme/example", "PR_NUMBER": pr_num, "GITHUB_OUTPUT": str(Path(td) / "out"), "CLAUDE_FIXER_PAUSE": "false"},
            ), mock.patch.object(scan, "fixer_busy", return_value=False), mock.patch.object(
                scan, "MAX_PAGES", 2,
            ), mock.patch.object(scan, "_gh_json", side_effect=api_fn), mock.patch("builtins.print") as printed:
                self.assertEqual(scan.main(), 0)
                self.assertIn("count=0", (Path(td) / "out").read_text(encoding="utf-8"))
                self.assertTrue(any("fetch-failed" in call.args[0] for call in printed.call_args_list))


class HygieneAndBudgetTests(unittest.TestCase):
    def test_pure_ascii_lf_and_loc_budgets(self) -> None:
        in_git = (ROOT / ".git").exists()
        autocrlf = False
        if in_git:
            cfg = subprocess.run(["git", "config", "--bool", "core.autocrlf"], cwd=str(ROOT), capture_output=True, timeout=15)
            autocrlf = cfg.returncode == 0 and cfg.stdout.strip() == b"true"
        for rel, cap in (
            ("scripts/ci/claude_fixer_receipts.py", 719),
            ("scripts/ci/claude_conflict_scan.py", 800),
            ("scripts/tests/test_ci_fixer_receipts_and_scan_scaling.py", 700),
        ):
            with self.subTest(file=rel):
                raw = (ROOT / rel).read_bytes()
                blobs = [raw.replace(b"\r\n", b"\n") if autocrlf else raw]
                if in_git:
                    probe = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=str(ROOT), capture_output=True, timeout=15)
                    if probe.returncode == 0:
                        blobs.append(probe.stdout)
                for blob in blobs:
                    self.assertNotIn(b"\r", blob)
                    self.assertTrue(blob.endswith(b"\n"))
                    self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in blob))
                    lines = blob.splitlines()
                    self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in lines))
                    self.assertLessEqual(len(lines), cap, f"{rel}: {len(lines)} > {cap}")


if __name__ == "__main__":
    unittest.main()
