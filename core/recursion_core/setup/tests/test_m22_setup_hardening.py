"""Regression tests for setup parsing, descriptor ownership and socket wait bounds."""

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.setup import adapter_posture as posture
from recursion_core.setup import config_introspect as config
from recursion_core.setup import import_, open_guard, up, value_rule


class ImportTests(unittest.TestCase):
    def test_deep_json_does_not_raise_after_decoding(self):
        data = b'{"model":"atlas","env":' + b"[" * 1200 + b'"other"' + b"]" * 1200 + b"}"
        try:
            json.loads(data)
        except RecursionError:
            self.assertIsNone(import_._parse(data, "json"))
        else:
            self.assertEqual(import_._parse(data, "json"), {"model": "atlas"})

    def test_deep_secret_inherits_only_its_own_branch_flag(self):
        # Some JSON decoders hit their own depth limit before the collector runs.
        branch = "/private"
        for _ in range(600):
            branch = [{"child": branch}]
        parsed = {"projects": {"/private": {}, "/public": {}}, "other": "/public", "EnV": branch}
        with mock.patch.object(import_.json, "loads", return_value=parsed):
            result = import_._parse(b"{}", "json")
        self.assertEqual(result, {"folders": [{"path": "/public", "trust": "user_choice"}]})

    def test_profile_exemption_preserves_other_matches_and_duplicates(self):
        parsed = {
            "model": "atlas",
            "profiles": {"a": {"model": "atlas"}, "b": {"model": "atlas"}, "c": {"model": "other"}},
            "extra": ["atlas", "same", "same", "atlas"],
        }
        others = value_rule.model_others(parsed, "atlas")
        self.assertEqual(others, ["same", "same", "other", "atlas", "atlas"])
        self.assertFalse(value_rule.model_allowed("atlas", others))

    def test_profile_filter_does_not_rescan_unrelated_values(self):
        comparisons = 0

        class CountedModel(str):
            def __eq__(self, other):
                nonlocal comparisons
                comparisons += 1
                return super().__eq__(other)

        size = 100
        # string_values visits the unrelated strings first, ahead of every profile.
        parsed = {"model": "atlas", "profiles": {str(i): {"model": "atlas"} for i in range(size)},
                  "extra": ["other"] * size}
        self.assertEqual(value_rule.model_others(parsed, CountedModel("atlas")), parsed["extra"])
        self.assertLessEqual(comparisons, 3 * size)


class OpenWalkTests(unittest.TestCase):
    def test_close_failure_releases_child_once_for_directory_and_file(self):
        path = os.path.join(os.sep, "dir", "file")
        for failing_fd in (10, 11):
            with self.subTest(failing_fd=failing_fd), mock.patch.object(open_guard, "os", sep=os.sep) as fs:
                fs.open.side_effect = [10, 11, 12]
                fs.close.side_effect = [None] * (failing_fd - 10) + [OSError("close failed"), None]
                with self.assertRaisesRegex(OSError, "close failed"):
                    open_guard._open_walk(path, 1, 2)
                self.assertEqual(fs.close.call_args_list, [mock.call(fd) for fd in range(10, failing_fd + 2)])

    def test_failed_file_open_closes_only_the_owned_parent(self):
        with mock.patch.object(open_guard, "os", sep=os.sep) as fs:
            fs.open.side_effect = [10, 11, OSError("open failed")]
            with self.assertRaisesRegex(OSError, "open failed"):
                open_guard._open_walk(os.path.join(os.sep, "dir", "file"), 1, 2)
            self.assertEqual(fs.close.call_args_list, [mock.call(10), mock.call(11)])


class ConfigTests(unittest.TestCase):
    def test_json_null_is_not_an_optional_layer(self):
        with self.assertRaises(config.ConfigError):
            config.load_layer_text("null", "json")
        self.assertEqual(config.load_layer_text("{}", "json"), {})
        self.assertEqual(config._layer(None), {})

    def test_unhashable_accepted_keys_refuse_the_switch_without_changes(self):
        session = config.ConfigSession()
        before = session.snapshot()
        for invalid in ([], {}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(config.ConfigError):
                    session.switch_preset("power", accept=[invalid])
                self.assertIs(session.snapshot(), before)


class PostureTests(unittest.TestCase):
    def _inspect(self, adapter, text):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home, "." + adapter, "settings.json")
            path.parent.mkdir()
            path.write_bytes(text.encode("ascii"))
            found = posture.inspect(home, {}, lambda _: None, read=lambda path, *_: Path(path).read_bytes())
        return next(item for item in found if item["adapter"] == adapter)

    def test_nonstandard_constants_in_unrelated_fields_refuse_json_and_jsonc(self):
        for adapter in ("claude", "gemini"):
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(adapter=adapter, literal=literal):
                    result = self._inspect(adapter, '{"other": [' + literal + ']}')
                    self.assertEqual(result["status"], "unparseable")
                    self.assertEqual(result["signals"], [])
                    self.assertNotIn(literal, result["note"])
            self.assertEqual(self._inspect(adapter, '{"other": "NaN"}')["status"], "default_enabled")

    def test_explicit_null_table_is_distinct_from_a_missing_table(self):
        for adapter, key in (("claude", "env"), ("gemini", "privacy"), ("gemini", "telemetry")):
            with self.subTest(adapter=adapter, key=key):
                result = self._inspect(adapter, json.dumps({key: None}))
                self.assertEqual(result["status"], "unparseable")
                self.assertEqual(result["note"], posture._REASONS["wrong_type"])
                self.assertEqual(self._inspect(adapter, "{}")["status"], "default_enabled")

    def test_opencode_signals_and_status_share_one_read_of_each_switch(self):
        env = mock.Mock()
        env.get.side_effect = ["0", "yes", None, None, None, None]
        result = posture._opencode(None, env, os.path.abspath, None)
        self.assertEqual(env.get.call_args_list, [mock.call(name) for name in posture._OPENCODE_ENV])
        self.assertEqual(result["signals"], ["OPENCODE_DISABLE_AUTOUPDATE=unset",
                                             "OPENCODE_DISABLE_SHARE=on",
                                             "OPENCODE_DISABLE_MODELS_FETCH=unset"])
        self.assertEqual(result["status"], "partial")

    def test_remediation_skips_malformed_subjects_and_keeps_valid_rows_once(self):
        checks = [{"id": posture.CHECK_ID, "subject": subject, "detail": "posture partial; details"}
                  for subject in ([], {}, None, "codex", "codex")]
        entries = posture.remediation({"checks": checks})["adapters"]
        self.assertEqual([item["adapter"] for item in entries], ["codex"])


class SocketBoundTests(unittest.TestCase):
    def test_invalid_budget_never_attempts_a_connection(self):
        with mock.patch.object(up, "_try_connect", return_value=True) as connect:
            for bound in (float("inf"), float("-inf"), float("nan"), 0, -1):
                with self.subTest(bound=bound):
                    self.assertFalse(up.wait_for_socket("service.sock", bound))
            connect.assert_not_called()

    @mock.patch.object(up.sys, "platform", "linux")
    def test_nonfinite_bound_refuses_before_service_start_or_injected_wait(self):
        for bound in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(bound=bound):
                runner, wait = mock.Mock(return_value=0), mock.Mock(return_value=True)
                out = io.StringIO()
                code = up.command(out=out, report={"checks": []}, runner=runner, socket_wait=wait, bound_s=bound)
                self.assertEqual(code, up.EXIT_REFUSED)
                self.assertEqual(json.loads(out.getvalue())["code"], "unconfirmed")
                runner.assert_not_called()
                wait.assert_not_called()


class InvalidSocketBudgetTests(unittest.TestCase):
    @mock.patch.object(up.sys, "platform", "linux")
    def test_invalid_budgets_refuse_before_service_start_wait_or_connect(self):
        for bound in (True, False, None, "1", 10**400, 0, -0.5, float("nan"), float("inf"), float("-inf")):
            with self.subTest(bound=bound), mock.patch.object(up, "_try_connect", return_value=True) as connect:
                self.assertFalse(up.wait_for_socket("service.sock", bound))
                connect.assert_not_called()
                out, runner, wait = io.StringIO(), mock.Mock(return_value=0), mock.Mock(return_value=True)
                code = up.command(out=out, report={"checks": []}, runner=runner, socket_wait=wait, bound_s=bound)
                self.assertEqual((code, json.loads(out.getvalue())["code"]), (up.EXIT_REFUSED, "unconfirmed"))
                runner.assert_not_called()
                wait.assert_not_called()


if __name__ == "__main__":
    unittest.main()
