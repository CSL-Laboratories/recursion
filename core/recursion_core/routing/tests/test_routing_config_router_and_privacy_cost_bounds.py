"""The routing loader, the decision and the privacy router hold plain data only.

A ``str`` subclass may answer ``==`` and ``hash()`` with anything, a mapping may change between two reads, and a
live set may be resized while it is walked. None of these may name a vendor, an engine or an account the
config does not, and none may escape as a raw ``TypeError``, ``RuntimeError`` or ``ValueError``.
"""

from __future__ import annotations

import copy
import threading
import time
import unittest

from recursion_core.routing import config as rc
from recursion_core.routing import privacy_cost_router as pcr
from recursion_core.routing import router
from recursion_core.routing.tests.fixtures import CONFIG, KEYS, ROUTES, SENTRY, config


class Same(str):
    """Equal to everything."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class Unhashable(str):
    __hash__ = None


class Twin(str):
    """Equal by text, but in another hash slot, so one dict can hold it beside the plain string."""

    def __hash__(self):
        return str.__hash__(self) ^ 1

    def __eq__(self, other):
        return self is other or str.__eq__(self, other)


class Moving(dict):
    """A mapping another thread resizes while it is being iterated."""

    def items(self):
        for pair in dict.items(self):
            dict.__setitem__(self, f"extra-{len(self)}", {"provider": "xai"})
            yield pair


def _load(edit=None, routes=None, keys=None):
    raw = copy.deepcopy(CONFIG)
    if edit is not None:
        edit(raw)
    return rc.load_config(raw, copy.deepcopy(ROUTES) if routes is None else routes, KEYS if keys is None else keys)


def _fallback(engine="codex", **connection):
    route = copy.deepcopy(ROUTES[engine]["route"])
    route["connection"].update(connection)
    return {"on_limit": "fallback", "fallback": [route]}


class _Case(unittest.TestCase):
    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(rc.ConfigError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)


class ConfigIdentityTests(_Case):
    def test_an_equality_spoof_names_no_vendor_kind_or_policy(self):
        cases = (
            ("unknown_vendor", lambda c: c["logins"][0].update(vendor=Same("nobody"))),
            ("bad_login", lambda c: c["logins"][0].update(kind=Same("free"))),
            ("unknown_engine", lambda c: c["logins"][0].update(engines=[Same("nothing")])),
            ("bad_undetected_rule", lambda c: c.update(undetected_rule=Same("whatever"))),
        )
        for code, edit in cases:
            with self.subTest(code=code):
                self.refused(code, _load, edit)

    def test_a_fallback_cannot_pass_for_the_configured_account(self):
        # Billed to "other-account", which no login names.
        limits = _fallback(id=Same("other-account"))
        self.refused("fallback_not_a_login", _load, lambda c: c["default"].update(limits=limits))
        routes = copy.deepcopy(ROUTES)
        routes["claude_code"]["route"]["limits"] = limits
        self.refused("fallback_not_a_login", _load, routes=routes)

    def test_a_spoofed_launch_connection_does_not_match_the_login(self):
        class Account(Same):
            def __hash__(self):
                return hash("chatgpt-main")

        routes = copy.deepcopy(ROUTES)
        routes["codex"]["route"]["connection"]["id"] = Account("other-account")
        # The catalog holds the account routes.json really launches, so the login names an unknown one.
        self.refused("unknown_connection", _load, routes=routes)

    def test_a_spoofed_key_provider_is_not_the_logins_vendor(self):
        keys = dict(KEYS, **{"xai-api": {"provider": Same("nobody")}})
        self.refused("credential_mismatch", _load, keys=keys)

    def test_string_subclasses_load_as_plain_strings(self):
        def edit(c):
            login = c["logins"][0]
            for name in ("id", "vendor", "kind", "connection_id"):
                login[name] = Unhashable(login[name])
            login["engines"] = [Unhashable("claude_code")]
            c["default"]["engine"] = Unhashable("claude_code")
            c["rules"][0]["id"] = Unhashable(c["rules"][0]["id"])
            c["rules"][0]["when"] = {"task_kind": [Unhashable("review")], "tags_all": [Unhashable("fast")]}
            c["undetected_rule"] = Unhashable("skip")

        cfg = _load(edit)
        login = cfg.logins["anthropic-sub"]
        texts = [login.id, login.vendor, login.kind, login.connection_id, *login.engines, cfg.default.engine,
                 cfg.rules[0].id, *cfg.rules[0].task_kind, *cfg.rules[0].tags_all, cfg.undetected_rule]
        for text in texts:
            self.assertIs(type(text), str, text)
        self.assertEqual(login, config().logins["anthropic-sub"])

    def test_two_member_names_with_one_text_are_refused(self):
        routes = copy.deepcopy(ROUTES)
        routes["codex"]["route"]["connection"][Twin("id")] = "other-account"
        self.refused("bad_config", _load, routes=routes)


class ConfigSnapshotTests(_Case):
    def test_the_login_id_checked_is_the_one_published(self):
        class Flip(dict):
            reads = 0

            def __getitem__(self, name):
                if name == "id":
                    self.reads += 1
                    return "anthropic-sub" if self.reads == 1 else "Not An Id\n"
                return super().__getitem__(name)

        cfg = _load(lambda c: c["logins"].__setitem__(0, Flip(c["logins"][0])))
        self.assertEqual(sorted(cfg.logins), sorted(login["id"] for login in CONFIG["logins"]))

    def test_the_key_provider_checked_is_the_one_catalogued(self):
        class Meta(dict):
            def get(self, name, default=None):
                value = super().get(name, default)
                self["provider"] = None
                return value

        self.assertEqual(rc.catalog({}, {"k": Meta(provider="xai")}), {"k": {"vendor": "xai", "kind": "api_key"}})

    def test_a_document_resized_while_it_is_read_never_raises_raw(self):
        self.assertEqual(_load(keys=Moving(KEYS)).logins, config().logins)
        moving = Moving(copy.deepcopy(CONFIG))
        self.assertEqual(rc.load_config(moving, ROUTES, KEYS).logins, config().logins)


class ConfigBoundTests(_Case):
    def test_shared_references_cannot_expand_without_bound(self):
        # 21 small lists that read as two million: 60 of them would never finish.
        value: list = []
        for _ in range(20):
            value = [value, value]
        routes = copy.deepcopy(ROUTES)
        routes["codex"]["route"]["connection"]["metadata"] = value
        self.refused("bad_config", _load, routes=routes)

    def test_number_subclasses_are_not_json_numbers(self):
        class Whole(int):
            pass

        class Real(float):
            pass

        for number in (Whole(1), Real(1.0)):
            routes = copy.deepcopy(ROUTES)
            routes["codex"]["deadline_s"] = number
            with self.subTest(kind=type(number).__name__):
                self.refused("bad_config", _load, routes=routes)

    def test_a_huge_inherited_fallback_engine_is_a_config_error(self):
        routes = copy.deepcopy(ROUTES)
        limits = routes["claude_code"]["route"]["limits"] = _fallback()
        limits["fallback"][0]["engine"] = 10 ** 5000  # its decimal text is over the interpreter's digit limit
        self.refused("bad_limits", _load, routes=routes)


class DecisionTests(unittest.TestCase):
    def test_unhashable_task_strings_decide_like_plain_ones(self):
        cfg = config()
        for plain, odd in (
                ({"task_kind": "review"}, {"task_kind": Unhashable("review")}),
                ({"tags": ["cheap"]}, {"tags": [Unhashable("cheap")]}),
                ({"hand_pick": {"engine": "codex", "model": "m"}},
                 {"hand_pick": {"engine": Unhashable("codex"), "model": Unhashable("m")}})):
            with self.subTest(task=plain):
                answer = router.decide(cfg, SENTRY, odd)
                self.assertTrue(answer["ok"])
                self.assertEqual(answer, router.decide(cfg, SENTRY, plain))
                self.assertIs(type(answer["model"]), str)

    def test_a_spoofed_hand_pick_engine_is_refused_as_unknown(self):
        class Codex(Same):
            def __hash__(self):
                return hash("codex")

        # Its text names no engine, but it finds codex's login in every dict.
        answer = router.decide(config(), SENTRY, {"hand_pick": {"engine": Codex("elsewhere")}})
        self.assertEqual((answer["ok"], answer["code"]), (False, "bad_hand_pick"))

    def test_a_spoofed_tag_does_not_match_a_rule(self):
        class Cheap(Same):
            def __hash__(self):
                return hash("cheap")

        answer = router.decide(config(), SENTRY, {"tags": [Cheap("costly")]})
        self.assertEqual(answer["reason"], "default")

    def test_a_snapshot_with_an_unknown_or_doubled_engine_is_malformed(self):
        up, down = {"routable": True}, {"routable": False, "reason": "signed_out"}
        for engines in ({Same("elsewhere"): up}, {"codex": down, Twin("codex"): up}):
            with self.subTest(engines=[str(name) for name in engines]):
                self.assertEqual(router.snapshot({"engines": engines}), (None, "detection_malformed"))

    def test_a_snapshot_publishes_plain_reason_codes(self):
        entries, err = router.snapshot({"engines": {"codex": {"routable": False, "reason": Unhashable("signed_out")}}})
        self.assertIsNone(err)
        self.assertIs(type(entries["codex"]["reason"]), str)


class PrivacyPolicyTests(unittest.TestCase):
    def test_a_live_lane_set_is_read_as_one_snapshot(self):
        """Fails on the old code only without the GIL: there the walk met ``Set changed size during iteration``."""
        live: set = set()
        names = [f"lane-{i}" for i in range(200)]
        stop = threading.Event()

        def churn():
            while not stop.is_set():
                for name in names:
                    live.add(name)
                live.clear()

        workers = [threading.Thread(target=churn) for _ in range(2)]
        for worker in workers:
            worker.start()
        try:
            until = time.monotonic() + 0.5
            while time.monotonic() < until:
                policy = pcr.Policy(allowed_lane_ids=live)
                self.assertLessEqual(policy.allowed_lane_ids, frozenset(names))
        finally:
            stop.set()
            for worker in workers:
                worker.join(30)


if __name__ == "__main__":
    unittest.main()
