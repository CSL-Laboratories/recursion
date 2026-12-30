"""Secret redaction, pixel bounds, escrow snapshots and screenshot decoding of the desktop driver.

* A node that holds a secret under a telling key (``password``, ``attributes.api_token``) is redacted,
  and a numeric flag (``"secure": 1``) counts as set.
* Pixels are 0-based: ``x == width`` and ``y == height`` are off screen.
* An ordinary key that only resembles a secret one (``tokenCount``, ``reasoning_tokens``, ``pinToTaskbar``)
  hides nothing, an unfamiliar compound (``verification_pin``, ``user_tokens``) hides its node, and the time
  to judge a key grows linearly with its length.
* An escrow snapshot checks and copies the items of ``list`` and ``tuple`` subclasses too, and never
  mixes the items of two states of a list that another thread replaces.
* A screenshot that is not base64 is refused with ``ComputerUseError``.

Every value is fake, and every test runs the same on each system.
"""

from __future__ import annotations

import base64
import json
import math
import threading
import time
import unittest

from recursion_core.hostos import computer_use as desktop
from recursion_core.hostos import cua_escrow as escrow

LEAK = "fake-hunter2"
HIDDEN = "[REDACTED]"
WIDTH, HEIGHT = 40, 30


class _Items(list):
    """A list subclass; unlike a list, its instances have a ``__dict__``."""


class _Pair(tuple):
    """A tuple subclass whose instances have a ``__dict__``."""


class _Shy(list):
    """Holds items that its own iterator does not show."""

    def __iter__(self):
        return iter(())


class SecretNodeContract(unittest.TestCase):
    def assert_hidden(self, node):
        out = desktop.redact_accessibility_tree(node)
        self.assertIs(True, out.get("redacted"), out)
        self.assertNotIn(LEAK, json.dumps(out))
        return out

    def assert_shown(self, node):
        out = desktop.redact_accessibility_tree(node)
        self.assertNotIn("redacted", out)
        self.assertEqual(node, out)

    def test_a_secret_key_redacts_its_node(self):
        for key in (
            "password", "Password", "user_password", "userPassword", "pass-word", "passwd", "pwd",
            "passphrase", "passcode", "pin", "userPin", "secret", "client_secret", "token", "api_token",
            "accessToken", "credentials", "api_key", "apiKey", "private-key", "API Key", "api.key",
            "apikey", "APIKey", "private_key", "auth_token", "authToken", "authtoken", "access_token",
            "csrf_token", "csrf-token", "XSRFToken", "refreshTokens", "tokens", "token2", "tokenValue", "token_id",
            "tokenBlob", "bearer", "bearerToken", "cookie", "Set-Cookie", "session_cookie", "sessioncookie",
            "credential", "userCredential", "otp", "otpCode", "totp", "totp_seed", "PIN", "userPIN", "pin_code",
            "pincode", "pin-entry", "ssn", "userSSN", "cvv", "cvv2", "cardCvc", "PASSWORD", "PassWord", "secretArn",
            "tokenCountSecret", "password_token_count", "token_count_token", "Enter PIN to start",
            "tokenizerPassword", "tokenizerpassword",
            "access_tokens", "authTokens", "id_tokens", "csrfTokens", "session_tokens", "bearer_tokens", "apiTokens",
            "oauth_tokens", "OAuthTokens", "jwt_tokens", "reset_tokens", "device-tokens", "accesstokens",
            "tokens_value", "reasoning_token", "reasoning_tokens_password", "reasoning_tokens_access_token", "pins",
            "pinNumber", "pin_value", "pinInput", "account_pin", "cardPin", "sim_pin", "unlockPin", "confirm-pin",
            "new_pin", "currentPin", "security_pin", "pin_digits", "pinTabPassword", "pin_sha256", "raw_pin",
            "verification_pin", "one_time_pin", "transactionPin", "security_tokens", "user_tokens",
            "garage_pin", "pin_to", "pin_tab_pin", "pin_to_taskbar_code", "user_pin_length", "gift_tokens", "usertokens",
            "cached_access_tokens", "total_security_tokens", "security_token_count", "access_token_count",
            "verification_tokens_used", "accesstoken_count",
        ):
            with self.subTest(key=key):
                out = self.assert_hidden({"role": "text", key: LEAK, "value": LEAK})
                self.assertEqual((HIDDEN, HIDDEN), (out[key], out["value"]))

    def test_a_secret_key_in_metadata_redacts_the_node(self):
        for label, meta in (
            ("mapping", {"api_token": LEAK}),
            ("nested", {"data": {"password": LEAK}}),
            ("list", [{"password": LEAK}]),
            ("name_pair", [{"name": "api_token", "value": LEAK}]),
            ("key_pair", [{"key": "api_token", "value": LEAK}]),
            ("attr_pair", [{"attr": "apiKey", "val": LEAK}]),
        ):
            with self.subTest(meta=label):
                out = self.assert_hidden({"role": "text", "attributes": meta, "value": LEAK})
                self.assertEqual(HIDDEN, out["value"])

    def test_a_secret_of_any_shape_is_hidden(self):
        for label, held in (("list", [LEAK]), ("tuple", (LEAK,)), ("mapping", {"text": LEAK}), ("bytes", LEAK.encode())):
            with self.subTest(shape=label):
                self.assert_hidden({"role": "text", "password": held})
        out = self.assert_hidden({"role": "text", "pin": 4321})
        self.assertEqual(HIDDEN, out["pin"])

    def test_numeric_flags_count_as_set(self):
        for flag in ("secure", "sensitive", "isPassword", "protected", "is_secure", "AXSecure"):
            for on in (1, 2, -1, 1.0, math.nan, True, "1", "true"):
                with self.subTest(flag=flag, on=on):
                    self.assert_hidden({"role": "text", flag: on, "value": LEAK})
                    self.assert_hidden({"role": "text", "attributes": {flag: on}, "value": LEAK})
                    self.assert_hidden({"role": "text", "attributes": [{"key": flag, "value": on}], "value": LEAK})

    def test_flags_that_are_off_and_plain_nodes_are_shown(self):
        for flag in ("secure", "sensitive", "isPassword", "password", "protected"):
            for off in (0, 0.0, False, None, "", "0", "false", "No"):
                with self.subTest(flag=flag, off=off):
                    self.assert_shown({"role": "text", flag: off, "value": "plain"})
                    self.assert_shown({"role": "text", "attributes": {flag: off}, "value": "plain"})
        for key in ("spinning", "shipping", "keyboard", "description", "count"):
            with self.subTest(key=key):
                self.assert_shown({"role": "text", key: 1, "attributes": {key: "plain"}, "value": "plain"})

    def test_an_ordinary_key_that_resembles_a_secret_one_is_shown(self):
        child = {"id": "b", "role": "text", "value": "plain"}
        for key in (
            "tokenCount", "token_count", "token-count", "TokenCount", "tokencount", "tokenizer", "Tokenizer",
            "tokenizerName", "tokenized", "tokenization", "tokenLimit", "tokenType", "tokensUsed", "maxTokens",
            "max_tokens", "inputTokens", "tokenExpiresAt", "pinToTaskbar", "pin_to_taskbar", "PinToStart",
            "canPinToTop", "pinned", "isPinned", "unpin", "pinLength", "cookieConsent", "cookiesEnabled",
            "secretary", "insecure", "className", "hotpink", "opinion",
            "reasoning_tokens", "cache_read_tokens", "cache_write_tokens", "tokenCounts", "pinToTaskBar",
            "data-pin-to-taskbar", "token_counts", "input_tokens", "output_tokens", "prompt_tokens",
            "completion_tokens", "total_tokens", "cache_read_input_tokens", "cacheWriteInputTokens",
            "reasoningOutputTokens", "completion_tokens_details", "tokens_in", "tokensPerSecond", "reasoningtokens",
            "session_input_tokens", "pin_state", "pin_tab", "pinPosition", "is-pinned", "map_pins",
            "used_tokens", "remaining_tokens", "budget_tokens", "billable_tokens", "cached_tokens", "audio_tokens",
            "image_tokens", "text_tokens", "context_tokens", "num_tokens", "token_limit", "token_budget", "token_usage",
            "token_rate", "max_tokens_per_request", "pin_to_start", "pin_to_top", "pin_tabs", "pin_window", "pin_panel",
            "pin_sidebar", "pin_item", "pin_icon", "pin_position", "pin_button", "data_pin_to_taskbar",
        ):
            for val in (7, True, "plain", ["plain"]):
                with self.subTest(key=key, val=val):
                    self.assert_shown({"id": "a", "role": "group", key: val, "value": "plain", "children": [child]})
                    self.assert_shown({"role": "text", "attributes": {key: val}, "value": "plain"})
                    self.assert_shown({"id": key, "role": "text", "name": key, "value": val})
                    for name in ("name", "key", "attr"):
                        self.assert_shown({"role": "text", "attributes": [{name: key, "value": val}], "value": "plain"})

    def test_only_a_whole_key_that_names_a_counter_is_shown(self):
        for key in (
            "session_tokens_in_cache", "sessionTokensInCache", "tokens_in_cache", "session_tokens_used",
            "session_token_count", "request_tokens_total", "input_tokens_in_cache", "cache_session_tokens",
            "user_tokens_used_for_sign_in", "userTokensUsedForSignIn", "tokens_used_for_sign_in", "user_tokens_used",
            "token_count_for_sign_in", "input_tokens_for_sign_in", "session_input_tokens_for_sign_in",
            "cookies_used_for_sign_in", "otp_used_for_sign_in", "user_cookie_type_value", "tokenizer_tokens",
            "max_tokens_\u5bc6\u7801",
        ):
            with self.subTest(hidden=key):
                self.assert_hidden({"role": "text", key: LEAK, "value": LEAK})
                self.assert_hidden({"role": "text", "attributes": {key: LEAK}, "value": LEAK})
                self.assert_hidden({"role": "text", "attributes": [{"name": key, "value": LEAK}], "value": LEAK})
        for key in (
            "session_input_tokens", "sessionInputTokens", "session_cache_read_tokens", "turn_output_tokens",
            "run_total_tokens", "request_max_tokens", "model_max_tokens", "response_reasoning_tokens",
            "cache_creation_input_tokens", "accepted_prediction_tokens", "max_new_tokens", "max_tokens_to_sample",
            "input_tokens_used", "prompt_token_count", "candidates_token_count", "cached_content_token_count",
            "tool_use_prompt_token_count", "daily_token_limit", "tokens_per_minute", "otp_length", "cookie_count",
            "show_cookie_banner", "tokenizer_name",
        ):
            with self.subTest(shown=key):
                self.assert_shown({"role": "text", key: 7, "attributes": {key: 7}, "value": "plain"})

    def test_the_time_to_judge_a_key_grows_linearly_with_its_words(self):
        def cost(word, count):
            node = {"role": "text", "_".join([word] * count): 1}
            best = math.inf
            for _ in range(7):
                start = time.perf_counter()
                desktop.redact_accessibility_tree(node)
                best = min(best, time.perf_counter() - start)
            return best

        # 16 times the words: about 16 times the time when linear, about 256 times when quadratic.
        for word in ("tokens", "pin", "reasoning_tokens", "pin_tab", "plain", "input", "cache_read", "token_count",
                     "cookie_consent", "tokenizer"):
            with self.subTest(word=word):
                self.assertLess(cost(word, 4000), 64 * max(cost(word, 250), 1e-5))

    def test_a_usage_report_keeps_its_counters_and_its_subtree(self):
        usage = {"input_tokens": 5, "output_tokens": 6, "reasoning_tokens": 7, "cache_read_tokens": 8,
                 "cache_write_tokens": 9}
        child = {"id": "b", "role": "text", "value": "plain"}
        self.assert_shown({"id": "a", "role": "group", "attributes": usage, "usage": usage, "children": [child]})
        self.assert_hidden({"id": "a", "role": "group", "attributes": {**usage, "access_tokens": [LEAK]}, "value": LEAK})

    def test_a_label_that_asks_for_a_secret_hides_its_node(self):
        for label in ("PIN, length 4", "Enter PIN to start", "PIN (4 digits)", "Token type: Bearer", "PIN", "userPIN"):
            with self.subTest(label=label):
                self.assert_hidden({"role": "text", "name": label, "value": LEAK})
                self.assert_hidden({"role": "text", "attributes": [{"name": label, "value": LEAK}]})

    def test_an_ordinary_key_does_not_shield_a_secret(self):
        for node in (
            {"role": "text", "tokenCount": 7, "password": LEAK},
            {"role": "text", "tokenizer": {"api_token": LEAK}},
            {"role": "text", "attributes": [{"name": "tokenCount", "value": 7}, {"name": "pin", "value": LEAK}]},
            {"role": "text", "attributes": {"name": "tokenCount", "value": 7, "authToken": LEAK}},
            {"role": "text", "attributes": {"name": "tokenCount", "value": 7, "type": "password"}, "value": LEAK},
            {"role": "text", "attributes": {"name": "Password", "value": ""}, "value": LEAK},
            {"role": "text", "attributes": {"name": "sensitive field", "value": LEAK}, "value": LEAK},
        ):
            with self.subTest(node=node):
                self.assertIs(True, desktop.redact_accessibility_tree(node).get("redacted"))

    def test_only_the_secret_child_is_hidden(self):
        plain = {"id": "a", "role": "text", "value": "plain"}
        out = desktop.redact_accessibility_tree(
            {"id": "root", "role": "window", "children": [plain, {"id": "b", "role": "text", "password": LEAK}]}
        )
        self.assertNotIn("redacted", out)
        self.assertEqual(plain, out["children"][0])
        self.assertEqual(HIDDEN, out["children"][1]["password"])


class PixelBoundsContract(unittest.TestCase):
    ACTIONS = (
        ("move", {"x": 0, "y": 0}, (("x", WIDTH), ("y", HEIGHT))),
        ("click", {"x": 0, "y": 0}, (("x", WIDTH), ("y", HEIGHT))),
        ("drag", {"x": 0, "y": 0, "to_x": 0, "to_y": 0},
         (("x", WIDTH), ("y", HEIGHT), ("to_x", WIDTH), ("to_y", HEIGHT))),
        ("scroll", {"dy": 1, "x": 0, "y": 0}, (("x", WIDTH), ("y", HEIGHT))),
    )

    def setUp(self):
        self.driver = desktop.ComputerUseDriver(desktop.HeadlessDesktopBackend(width=WIDTH, height=HEIGHT))

    def test_the_first_and_last_pixels_are_valid(self):
        for action, args, axes in self.ACTIONS:
            for name, size in axes:
                for good in (0, size - 1):
                    with self.subTest(action=action, axis=name, good=good):
                        self.assertEqual(good, self.driver.normalize(action, {**args, name: good})[name])

    def test_the_size_itself_is_off_screen(self):
        for action, args, axes in self.ACTIONS:
            for name, size in axes:
                for bad in (-1, size, size + 1):
                    with self.subTest(action=action, axis=name, bad=bad):
                        with self.assertRaises(desktop.ComputerUseError) as caught:
                            self.driver.normalize(action, {**args, name: bad})
                        self.assertEqual("request_invalid", caught.exception.code)

    def test_a_screen_of_one_pixel_has_only_the_origin(self):
        def move(x):
            return desktop.normalize_action_arguments("move", {"x": x, "y": 0}, max_width=1, max_height=1)

        self.assertEqual({"x": 0, "y": 0}, move(0))
        with self.assertRaises(desktop.ComputerUseError):
            move(1)


class SnapshotContract(unittest.TestCase):
    def test_sequence_subclasses_become_exact_deep_copies(self):
        for kind, exact in ((_Items, list), (_Pair, tuple)):
            with self.subTest(kind=kind.__name__):
                inner = {"n": 1}
                live = kind([inner, _Items([1])])
                got = escrow._snapshot({"held": live})["held"]
                self.assertIs(exact, type(got))
                self.assertIs(list, type(got[1]))
                inner["n"] = 2
                live[1].append(2)
                self.assertEqual(exact([{"n": 1}, [1]]), got)

    def test_growing_a_list_subclass_leaves_the_snapshot_alone(self):
        live = _Items([1])
        got = escrow._snapshot(live)
        live.append(2)
        self.assertEqual([1], got)

    def test_a_list_replaced_by_another_thread_is_never_torn(self):
        # Only a build without a GIL can tear the copy; elsewhere the same contract holds trivially.
        size, rounds = 16384, 25
        states = ([1] * size, [2] * size)
        for kind in (list, _Items):
            with self.subTest(kind=kind.__name__):
                live, started, stop = kind(states[0]), threading.Event(), threading.Event()

                def replace(live=live, started=started, stop=stop):
                    while not stop.is_set():
                        for state in states:
                            live[:] = state
                        started.set()

                writer = threading.Thread(target=replace, daemon=True)
                writer.start()
                try:
                    self.assertTrue(started.wait(30))
                    got = [escrow._snapshot(live) for _ in range(rounds)]
                finally:
                    stop.set()
                    writer.join(30)
                self.assertFalse(writer.is_alive())
                torn = sum(1 for seq in got if len(seq) != size or len(set(seq)) != 1)
                self.assertEqual(0, torn)

    def test_items_and_attributes_of_a_subclass_are_checked(self):
        marked = _Items([1])
        marked.client_phash = "x"
        for label, live in (
            ("list_item", _Items([{"client_phash": "x"}])),
            ("tuple_item", _Pair([{"client_phash": "x"}])),
            ("unlisted_item", _Shy([{"client_phash": "x"}])),
            ("attribute", marked),
        ):
            with self.subTest(case=label):
                with self.assertRaises(escrow.EscrowError) as caught:
                    escrow.reject_client_hash({"held": live})
                self.assertIn("E_CUA_CLIENT_HASH", str(caught.exception))

    def test_a_list_subclass_that_holds_itself_is_refused(self):
        live = _Items()
        live.append(live)
        with self.assertRaises(escrow.EscrowError) as caught:
            escrow._snapshot(live)
        self.assertIn("E_CUA_SCHEMA_INVALID", str(caught.exception))


class _Camera:
    """A backend that returns one fixed screenshot."""

    def __init__(self, data):
        self.data = data

    def observe(self, action, arguments):
        return {"mime_type": "image/png", "bytes_len": 3, "data_base64": self.data}


class ScreenshotDecodingContract(unittest.TestCase):
    def shoot(self, data):
        driver = desktop.ComputerUseDriver(_Camera(data), allow_observe=True)
        return driver.run_observe_unlocked("screenshot", {"format": "png"})

    def test_invalid_base64_is_a_typed_refusal(self):
        for label, bad in (("alphabet", "@@@@"), ("padding", "QQ"), ("newline", "QUJD\n"), ("not_ascii", "\u00e9AAA")):
            with self.subTest(case=label):
                with self.assertRaises(desktop.ComputerUseError) as caught:
                    self.shoot(bad)
                self.assertEqual(("engine_error", "screenshot_invalid"), (caught.exception.code, caught.exception.reason))
                self.assertNotIn(bad, str(caught.exception))

    def test_valid_base64_passes_unchanged(self):
        data = base64.b64encode(b"abc").decode("ascii")
        self.assertEqual(data, self.shoot(data)["data_base64"])


if __name__ == "__main__":
    unittest.main()
