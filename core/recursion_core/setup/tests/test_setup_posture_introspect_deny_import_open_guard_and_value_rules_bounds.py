"""Bounds of the setup modules: posture, config introspection, deny, import, open guard, up, value rule, observe paths.

Each test class names one module. A test named ``still`` or ``stays`` holds what a fix must not change; every other
test fails on the code before the fix it names. All values are fake, no CLI is run and no store is opened.
"""

from __future__ import annotations

import errno
import io
import json
import os
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.setup import _observe_paths as observe_paths
from recursion_core.setup import adapter_posture, deny, open_guard, up, value_rule
from recursion_core.setup import config_introspect as ci
from recursion_core.setup import import_ as setup_import

FAKE = "fakefakefakefakefakefake"  # one lowercase word: only its prefix makes a value key-shaped
KEY = "sk-" + FAKE
QUIET = "[analytics]\nenabled = false\n[feedback]\nenabled = false\n"


class _Lying(str):
    """A str that answers every question about its text with something harmless."""

    def lower(self):
        return "harmless"

    casefold = lower

    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


class _Plain(str):
    """A str subclass that changes nothing, as a caller's own path type may be."""


class _HomeCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.makedirs(os.path.join(self.home, ".claude"))
        self.store = os.path.join(self.home, ".claude", ".credentials.json")

    def write(self, *parts: str, text: str) -> str:
        path = os.path.join(self.home, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.chmod(path, 0o600)
        return path


def _read(path: str, *_rest) -> bytes:
    """Stands in for the read gate, which refuses every read on a host without ``dir_fd``."""

    with open(path, "rb") as handle:
        return handle.read()


class ValueRuleTests(unittest.TestCase):
    def test_an_invisible_character_does_not_hide_a_credential_prefix(self) -> None:
        self.assertTrue(value_rule.credential_shaped(KEY))
        for mark in ("\u200b", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u034f", "\ufe0f", "\u3164", "\U000e0100"):
            for value in (mark + KEY, "s" + mark + "k-" + FAKE, "/work/" + mark + KEY):
                with self.subTest(value=ascii(value)):
                    self.assertTrue(value_rule.credential_shaped(value))

    def test_a_compatibility_letter_does_not_hide_a_credential_prefix(self) -> None:
        wide = "".join(chr(ord(char) + 0xFEE0) for char in KEY)
        for value in (wide, "\uff53\uff4b-" + FAKE, "\u017fk-" + FAKE, "/work/" + wide,
                      "\uff21KIA" + "FAKE0123456789AB"):
            with self.subTest(value=ascii(value)):
                self.assertTrue(value_rule.credential_shaped(value))

    def test_a_long_value_outside_ascii_is_withheld_without_folding_it(self) -> None:
        # Canonical ordering of a long run of combining marks takes the square of its length.
        with mock.patch.object(value_rule, "_as_it_looks", create=True) as looks:
            self.assertTrue(value_rule.credential_shaped("\u0301\u0323" * 4096))
            looks.assert_not_called()

    def test_plain_names_outside_ascii_still_show(self) -> None:
        for value in ("/work/caf\u00e9", "/work/\u65e5\u672c\u8a9e/app", "/a/\u0440\u0430\u0431\u043e\u0442"):
            with self.subTest(value=ascii(value)):
                self.assertFalse(value_rule.credential_shaped(value))

    def test_a_str_subclass_cannot_answer_the_checks(self) -> None:
        value = _Lying(KEY)
        self.assertTrue(value_rule.credential_shaped(value))
        self.assertEqual(value_rule.model_value(value, []), value_rule.WITHHELD)
        self.assertEqual(value_rule.name_value(value), value_rule.WITHHELD)
        self.assertEqual(value_rule.mode_value(value, value_rule.APPROVAL_WORDS), value_rule.UNKNOWN)

    def test_a_value_that_is_no_string_is_withheld_not_raised(self) -> None:
        for value in (None, True, 7, b"gpt-5", ["gpt-5"]):
            with self.subTest(value=value):
                self.assertEqual(value_rule.name_value(value), value_rule.WITHHELD)
                self.assertEqual(value_rule.model_value(value, []), value_rule.WITHHELD)
                self.assertEqual(value_rule.mode_value(value, value_rule.SANDBOX_WORDS), value_rule.UNKNOWN)

    def test_one_string_of_others_is_not_read_as_its_letters(self) -> None:
        self.assertEqual(value_rule.model_value("gpt-hunter", ["hunter"]), value_rule.WITHHELD)
        self.assertEqual(value_rule.model_value("gpt-hunter", "hunter"), value_rule.WITHHELD)
        self.assertEqual(value_rule.model_value("gpt-hunter", [None]), value_rule.WITHHELD)

    def test_one_string_of_words_is_not_a_list_of_words(self) -> None:
        for value in ("n", "never", "ever"):
            with self.subTest(value=value):
                self.assertEqual(value_rule.mode_value(value, "never"), value_rule.UNKNOWN)
        self.assertEqual(value_rule.mode_value("never", value_rule.APPROVAL_WORDS), "never")


def _dotted(parts: int) -> str:
    return ".".join(["k"] * parts)


class LongKeyTests(_HomeCase):
    """tomllib's work grows with the square of the parts of a key, so a long key never reaches it."""

    LONG = tuple(shape % _dotted(65) for shape in ("%s = 1\n", "[%s]\n", "[[%s]]\n", "t = {%s = 1}\n")) + (
        " . ".join(['"a.b"', "'c'"] * 33) + " = 1\n",
        "s = \"\"\"a\\\"\"\"\"\"\n" + _dotted(65) + " = 1\n",
        "s = '''x''''' # '\n" + _dotted(65) + " = 1\n",
    )
    SHORT = (
        _dotted(64) + " = 1\n",
        's = "' + _dotted(500) + '"\n',
        "s = '" + _dotted(500) + "'\n",
        's = """\n' + _dotted(500) + ' "" \\""" ' + _dotted(500) + '"""\n',
        "s = '''\n" + _dotted(500) + " '' " + _dotted(500) + "'''\n",
        "# " + _dotted(500) + " = 1\n",
        "".join(f"a{index}.b = 1.5\n" for index in range(200)),
    )

    def codex(self, text: str) -> str:
        self.write(".codex", "config.toml", text=QUIET.replace("[analytics]", text + "[analytics]", 1))
        rows = adapter_posture.inspect(self.home, {}, lambda _name: None, _read)
        return next(row["status"] for row in rows if row["adapter"] == "codex")

    def test_import_copies_nothing_from_a_file_with_a_long_key(self) -> None:
        for text in self.LONG:
            with self.subTest(text=text[:20]):
                self.assertIsNone(setup_import._parse(('model = "gpt-5"\n' + text).encode(), "toml"))

    def test_posture_calls_a_file_with_a_long_key_unparseable(self) -> None:
        for text in self.LONG:
            with self.subTest(text=text[:20]):
                self.assertEqual(self.codex(text), "unparseable")

    def test_a_long_key_is_refused_before_the_parser_sees_it(self) -> None:
        text = ("k." * 60_000 + "k = 1\n").encode()
        with mock.patch.object(setup_import.tomllib, "loads", return_value={}) as loads:
            self.assertIsNone(setup_import._parse(text, "toml"))
            loads.assert_not_called()

    def test_dots_in_text_comments_and_short_keys_still_parse(self) -> None:
        for text in self.SHORT:
            with self.subTest(text=text[:20]):
                self.assertEqual(setup_import._parse(('model = "gpt-5"\n' + text).encode(), "toml"),
                                 {"model": "gpt-5"})
                self.assertEqual(self.codex(text), "hardened")


class ImportTests(_HomeCase):
    HIDDEN = "/hunter-two-word"

    def folders(self, parsed: dict) -> list:
        found = setup_import._parse(json.dumps(parsed).encode("ascii"), "json")
        return [row["path"] for row in found.get("folders", [])]

    def test_a_secret_under_any_spelling_of_its_name_is_not_copied(self) -> None:
        for name in ("accessToken", "refreshToken", "OPENAI_API_KEY", "x-api-key", "api-key", "client_secret",
                     "clientSecret", "aws_secret_access_key", "privateKey", "db.password", "passphrase",
                     "httpHeaders", "Session Token"):
            with self.subTest(name=name):
                self.assertEqual(self.folders({"o": {name: self.HIDDEN}, "projects": {self.HIDDEN: {}, "/w": {}}}),
                                 ["/w"])
                self.assertEqual(self.folders({name: [{"v": self.HIDDEN}],
                                               "projects": {"/w" + self.HIDDEN + "/x": {}}}), [])

    def test_a_value_under_a_plain_name_still_leaves_the_folder(self) -> None:
        for name in ("cwd", "tokenizer", "max_tokens_file", "keyboard"):
            with self.subTest(name=name):
                self.assertEqual(self.folders({name: self.HIDDEN, "projects": {self.HIDDEN: {}}}), [self.HIDDEN])

    def test_the_command_prints_no_secret_stored_under_a_camel_case_name(self) -> None:
        self.write(".claude", "settings.json", text=json.dumps(
            {"oauth": {"accessToken": self.HIDDEN}, "projects": {self.HIDDEN: {}, "/work/app": {}}}))
        out = io.StringIO()
        with mock.patch.object(setup_import, "_read_bytes", _read):
            code = setup_import.command(out, source="claude", dry_run=True, home=self.home)
        self.assertEqual(code, 0, out.getvalue())
        self.assertNotIn("hunter", out.getvalue())
        self.assertEqual([row["path"] for row in json.loads(out.getvalue())["proposal"]["folders"]], ["/work/app"])

    def test_a_folder_path_that_hides_or_reorders_its_text_is_not_proposed(self) -> None:
        for mark in "\u200b\u200e\u200f\u061c\u202a\u202e\u2060\u2066\u2069\ufeff":
            with self.subTest(mark=ascii(mark)):
                self.assertEqual(self.folders({"projects": {f"/work/{mark}gpj": {}, "/work/app": {}}}), ["/work/app"])

    def test_a_key_shaped_folder_behind_a_joiner_is_not_proposed(self) -> None:
        self.assertEqual(self.folders({"projects": {"/work/\u200d" + KEY: {}, "/work/app": {}}}), ["/work/app"])

    def test_folders_are_compared_with_a_bounded_number_of_secrets(self) -> None:
        # Each folder holds a secret, so none is accepted and the cap on accepted folders never stops the scan.
        count = 3000
        parsed = {"env": {f"n{index}": f"/{index:05d}/secret-word" for index in range(count)},
                  "projects": {f"/{index:05d}/secret-word": {} for index in range(count)}}
        with mock.patch.object(setup_import, "_tainted", return_value=True) as tainted:
            self.assertEqual(setup_import._pick(parsed), {})
        self.assertLessEqual(tainted.call_count, 1024)

    def test_a_file_with_too_many_secrets_gives_no_folder(self) -> None:
        env = {f"n{index}": f"value-{index}" for index in range(5000)}
        found = setup_import._pick({"env": env, "model": "gpt-5", "projects": {"/work/app": {}}})
        self.assertEqual(found, {"model": "gpt-5"})


class DenyTests(_HomeCase):
    def test_a_home_of_another_path_kind_does_not_switch_the_check_off(self) -> None:
        self.assertTrue(deny.is_denied(self.store, self.home))
        entries = deny.denied_paths(self.home)
        for home in (_Plain(self.home), _Lying(self.home), os.fsencode(self.home), pathlib.Path(self.home)):
            with self.subTest(kind=type(home).__name__):
                self.assertIs(deny.is_denied(self.store, home), True)
                self.assertEqual(deny.denied_paths(home), entries)

    def test_a_home_that_is_no_path_is_refused_not_answered(self) -> None:
        for home in (7, True, ["/home/a"]):
            with self.subTest(home=home):
                with self.assertRaises(TypeError):
                    deny.is_denied(self.store, home)

    def test_no_home_still_names_no_store(self) -> None:
        for home in (None, ""):
            with self.subTest(home=home):
                self.assertIs(deny.is_denied(self.store, home), False)
                self.assertEqual(deny.denied_paths(home), ())


class OpenGuardTests(_HomeCase):
    def test_nothing_is_inside_an_empty_or_relative_root(self) -> None:
        path = os.path.join(os.path.realpath(os.getcwd()), "settings.json")
        for root in ("", ".", os.curdir + os.sep, None, 7, os.fsencode(self.home)):
            with self.subTest(root=root):
                self.assertIs(open_guard.inside_root(path, root), False)

    def test_an_absolute_root_still_holds_its_files(self) -> None:
        self.assertIs(open_guard.inside_root(self.store, self.home), True)
        self.assertIs(open_guard.inside_root(self.home, self.home), False)


class ObservePathsTests(_HomeCase):
    def refusal(self, path: str, **given) -> int:
        with self.assertRaises(OSError) as caught:
            observe_paths.refuse_linked_component(path, **given)
        return caught.exception.errno

    def test_a_parent_part_is_refused_not_folded_away(self) -> None:
        # link/.. is the parent of the link's target to the system; folded by text the link is never looked at.
        path = os.path.join(self.home, "link", os.pardir, "state")
        self.assertEqual(self.refusal(path, base=self.home), errno.EINVAL)
        self.assertEqual(self.refusal(path), errno.EINVAL)
        self.assertEqual(self.refusal(path.replace(os.sep, "/"), base=self.home), errno.EINVAL)

    def test_a_nul_is_refused_not_read_as_an_absent_name(self) -> None:
        self.assertEqual(self.refusal(os.path.join(self.home, "a\0b"), base=self.home), errno.EINVAL)

    def test_a_component_that_cannot_be_looked_at_is_not_absent(self) -> None:
        def lstat(path):
            raise PermissionError(errno.EACCES, "denied", path)

        blind = SimpleNamespace(sep=os.sep, lstat=lstat, path=SimpleNamespace(
            abspath=os.path.abspath, splitdrive=os.path.splitdrive, join=os.path.join,
            islink=lambda _path: False, lexists=lambda _path: False))
        self.assertEqual(self.refusal(os.path.join(self.home, "state"), os_mod=blind), errno.EACCES)

    def test_a_link_made_between_the_two_looks_is_refused(self) -> None:
        looks = iter((False, True))
        racing = SimpleNamespace(sep=os.sep, lstat=lambda _path: None, path=SimpleNamespace(
            abspath=os.path.abspath, splitdrive=os.path.splitdrive, join=os.path.join,
            islink=lambda _path: next(looks), lexists=lambda _path: False))
        self.assertEqual(self.refusal(os.path.join(os.path.abspath(os.sep), "state"), os_mod=racing), errno.ELOOP)

    def test_plain_present_and_absent_paths_still_pass(self) -> None:
        for path in (self.home, self.store, os.path.join(self.home, "..a", "b..", "...")):
            with self.subTest(path=path):
                observe_paths.refuse_linked_component(path, base=self.home)


class UpTests(unittest.TestCase):
    def up(self, *, report=None, result=0, answered=True, runner=None) -> tuple:
        out, calls = io.StringIO(), []

        def run(args):
            calls.append(args)
            return result

        with mock.patch.object(up, "sys", SimpleNamespace(platform="linux", stdout=None)), \
                mock.patch.object(up, "socket_path", return_value="control.sock"):
            code = up.command(out=out, runner=runner or run, report={"checks": []} if report is None else report,
                              socket_wait=lambda *_: answered, environ={})
        return code, json.loads(out.getvalue()), calls

    def test_only_none_or_an_exact_zero_is_a_success_of_the_runner(self) -> None:
        for result in (False, 0.0, True, "0", b"", type("Zero", (int,), {})(0)):
            with self.subTest(result=result):
                code, answer, calls = self.up(result=result)
                self.assertEqual((code, answer["code"], len(calls)), (1, "systemctl_failed", 1))
        for result in (None, 0):
            self.assertEqual(self.up(result=result)[0], 0)

    def test_only_true_says_the_socket_answered(self) -> None:
        for answered in ("false", 1, [False], object()):
            with self.subTest(answered=answered):
                code, answer, _calls = self.up(answered=answered)
                self.assertEqual((code, answer["code"]), (1, "unconfirmed"))
                self.assertNotIn("gui", answer)

    def test_a_check_that_is_not_whole_stops_the_start(self) -> None:
        whole = {"id": "daemon.unit", "state": "ok"}
        for check in ({"id": "daemon.unit"}, {"state": "ok"}, {"id": "daemon.unit", "state": "FAIL"},
                      {"id": "daemon.unit", "state": True}, {"id": b"daemon.unit", "state": "fail"},
                      {"id": _Lying("daemon.unit"), "state": "fail"}, {"id": "daemon.unit", "state": _Lying("fail")}):
            with self.subTest(check=check):
                self.assertIsNone(up.blocking_fails({"checks": [whole, check]}))
                code, answer, calls = self.up(report={"checks": [whole, check]})
                self.assertEqual((code, answer["code"], calls), (1, "doctor_failed", []))

    def test_every_doctor_state_is_still_a_whole_check(self) -> None:
        from recursion_core.setup import doctor

        self.assertEqual(up._STATES, doctor._STATES)
        rows = [{"id": f"check.{state}", "state": state} for state in doctor._STATES]
        self.assertEqual(up.blocking_fails({"checks": rows + [{"id": "daemon.socket", "state": "fail"}]}),
                         ["check.fail"])

    def test_any_error_of_the_runner_is_one_printed_refusal(self) -> None:
        for error in (ValueError("embedded null byte"), RuntimeError("no loop"), TypeError("bad")):
            with self.subTest(error=type(error).__name__):
                code, answer, _calls = self.up(runner=mock.Mock(side_effect=error))
                self.assertEqual((code, answer["code"]), (1, "systemctl_failed"))
        for error in (KeyboardInterrupt, SystemExit):
            with self.assertRaises(error):
                self.up(runner=mock.Mock(side_effect=error))

    def test_a_str_that_equals_everything_is_not_one_of_the_two_commands(self) -> None:
        with mock.patch.object(up.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            with self.assertRaises(ValueError):
                up.run_systemctl([_Lying("poweroff"), _Lying("--now")])
            run.assert_not_called()
            self.assertEqual(up.run_systemctl(up.RELOAD), 0)


class ConfigSessionTests(unittest.TestCase):
    def interrupted(self, change) -> None:
        with mock.patch.object(ci, "_compute", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                change()

    def test_an_interrupted_apply_leaves_no_value_for_the_next_change_to_publish(self) -> None:
        session = ci.ConfigSession("personal")
        before = session.snapshot()
        self.interrupted(lambda: session.apply({"network.egress": "allow"}, base_revision=0, human_approved=True))
        self.assertIs(session.snapshot(), before)
        after = session.set("surfaces.widgets", False)
        self.assertEqual((after.value("network.egress"), after.revision), ("ask", 1))

    def test_an_interrupted_set_or_unset_leaves_the_layer_as_it_was(self) -> None:
        for layer in (ci.USER, ci.SESSION):
            with self.subTest(layer=layer):
                session = ci.ConfigSession("personal")
                session.set("network.egress", "deny", layer=layer)
                self.interrupted(lambda: session.set("network.egress", "allow", layer=layer))
                self.assertEqual(session.set("surfaces.widgets", False).value("network.egress"), "deny")
                self.interrupted(lambda: session.unset("network.egress", layer=layer))
                self.assertEqual(session.set("surfaces.widgets", True).value("network.egress"), "deny")

    def test_an_interrupted_switch_keeps_the_preset(self) -> None:
        session = ci.ConfigSession("enterprise")
        real, calls = ci._compute, []

        def third(*args, **kwargs):  # the two looks at what the switch loosens pass; publishing it does not
            calls.append(1)
            if len(calls) == 3:
                raise KeyboardInterrupt
            return real(*args, **kwargs)

        with mock.patch.object(ci, "_compute", third), self.assertRaises(KeyboardInterrupt):
            session.switch_preset("power", accept=["permissions.process_exec"])
        after = session.set("surfaces.widgets", False)
        self.assertEqual((after.preset, after.value("permissions.process_exec")), ("enterprise", "deny"))

    def test_a_layer_text_is_bounded_before_it_is_parsed(self) -> None:
        for form, parser in (("toml", ci.tomllib), ("json", ci.json)):
            with self.subTest(form=form), mock.patch.object(parser, "loads", return_value={}) as loads:
                with self.assertRaises(ci.ConfigError):
                    ci.load_layer_text(" " * (32 * 1024 + 1), form)
                loads.assert_not_called()

    def test_a_layer_that_names_every_key_still_loads(self) -> None:
        text = json.dumps(dict(ci.DEFAULTS), indent=8)
        self.assertEqual(dict(ci.load_layer_text(text, "json")), dict(ci.DEFAULTS))


if __name__ == "__main__":
    unittest.main()
