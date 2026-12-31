"""Setup regressions with local fixtures, injected readers and fake descriptors only."""

import contextlib
import errno
import io
import json
import ntpath
import os
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import adapter_posture as posture
from recursion_core.setup import config_introspect as config
from recursion_core.setup import deny, import_, open_guard, up, value_rule


class _Home(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, *parts, data=b"{}"):
        path = os.path.join(self.home, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as stream:
            stream.write(data)
        return path


def _limited_encoding():
    """Model a locale unable to encode one character, even under UTF-8 mode."""
    encode = os.fsencode

    def limited(text):
        if type(text) is str and "\u2603" in text:
            raise UnicodeEncodeError("ascii", text, text.index("\u2603"), text.index("\u2603") + 1, "unavailable")
        return encode(text)

    return mock.patch.object(os, "fsencode", limited)


class PathTests(_Home):
    def test_unnameable_leaf_beyond_missing_directory_is_not_absent(self):
        path = os.path.join(self.home, "missing", "\u2603")
        with _limited_encoding(), self.assertRaises(OSError) as caught:
            paths.refuse_linked_component(path, base=self.home)
        self.assertEqual(caught.exception.errno, errno.EINVAL)

    def test_invalid_base_cannot_be_normalized_into_a_trusted_directory(self):
        for case, part in (("nul", "bad\0name"), ("encoding", "\u2603"), ("parent", os.pardir)):
            with self.subTest(case=case), _limited_encoding(), self.assertRaises(OSError) as caught:
                paths.refuse_linked_component(self.home, base=os.path.join(self.home, part))
            self.assertEqual(caught.exception.errno, errno.EINVAL)

    def test_invalid_paths_cannot_compare_as_equal_or_contained(self):
        with _limited_encoding():
            for suffix in ("\0file", "\u2603"):
                bad = os.path.join(self.home, suffix)
                self.assertFalse(paths.text_under(bad, self.home))
                self.assertFalse(paths.same_norm_path(bad, bad))

    def test_existing_file_cannot_be_a_missing_parent(self):
        fs = SimpleNamespace(sep=os.sep, path=mock.Mock(wraps=os.path), lstat=mock.Mock(side_effect=NotADirectoryError))
        fs.path.lexists.return_value = fs.path.islink.return_value = fs.path.isjunction.return_value = False
        with self.assertRaises(NotADirectoryError):
            paths.refuse_linked_component(os.path.join(self.home, "child"), base=self.home, os_mod=fs)

    def test_link_appearing_at_positive_existence_check_is_refused(self):
        link = False

        def appeared(_path):
            nonlocal link
            link = True
            return True

        fs = SimpleNamespace(sep=os.sep, path=mock.Mock(wraps=os.path))
        fs.path.islink.side_effect = lambda _: link
        fs.path.isjunction.return_value = False
        fs.path.lexists.side_effect = appeared
        with self.assertRaises(OSError) as caught:
            paths.refuse_linked_component(os.path.join(self.home, "new"), base=self.home, os_mod=fs)
        self.assertEqual(caught.exception.errno, errno.ELOOP)

    def test_windows_drive_relative_dot_part(self):
        fs = SimpleNamespace(path=ntpath, sep="\\")
        for path in ("C:..", "D:./state", "D:../state"):
            self.assertTrue(paths.has_dot_part(path, fs))
        self.assertFalse(paths.has_dot_part("D:.config/state", fs))

    def test_windows_store_components_with_trailing_dots_or_spaces(self):
        with mock.patch.object(deny.os, "name", "nt"):
            variants = ((".codex. ", "AUTH.JSON"), (".codex", "auth.json. "), (".codex", "auth.json. :stream"),
                        (".Pi.", "agent", "notes"))
            for index, parts in enumerate(variants):
                with self.subTest(case=index):
                    self.assertTrue(deny.is_denied(os.path.join(self.home, *parts), self.home))
            self.assertFalse(deny.is_denied(os.path.join(self.home, ".pi-other", "notes"), self.home))

    def test_deny_refuses_unencodable_names_even_without_a_home(self):
        bad = os.path.join(self.home, "private-\u2603")
        with _limited_encoding():
            for check, args in ((deny.denied_paths, (bad,)), (deny.is_denied, (bad, None)),
                                (deny.is_denied, (self.home, bad))):
                with self.subTest(check=check.__name__), self.assertRaises(ValueError) as caught:
                    check(*args)
                self.assertIn("str", str(caught.exception))
                self.assertNotIn("private", str(caught.exception))

    def test_scoped_relative_home_tracks_the_current_directory(self):
        other = os.path.join(self.home, "other")
        os.mkdir(other)
        with deny.scope(), contextlib.chdir(self.home):
            first = deny.denied_paths(".")
            with contextlib.chdir(other):
                self.assertTrue(deny.is_denied(os.path.join(other, ".codex", "auth.json"), "."))
                self.assertNotEqual(first, deny.denied_paths("."))
            self.assertEqual(first, deny.denied_paths("."))

    def test_home_with_parent_after_link_denies_both_spellings(self):
        home = os.path.join(self.home, "link", os.pardir)
        resolved = os.path.join(self.home, "real")
        realpath = os.path.realpath

        def resolve(path):
            return resolved if path == home else realpath(path)

        with mock.patch.object(deny.os.path, "realpath", resolve), deny.scope():
            for root in (self.home, resolved):
                self.assertTrue(deny.is_denied(os.path.join(root, ".codex", "auth.json"), home))

    def test_platform_missing_close_on_exec_refuses_before_open(self):
        fs = SimpleNamespace(O_NOFOLLOW=1, O_DIRECTORY=2, O_NONBLOCK=4, geteuid=lambda: 0,
                             open=mock.Mock(), O_RDONLY=0)
        fs.supports_dir_fd = {fs.open}
        with mock.patch.object(open_guard, "os", fs), self.assertRaises(open_guard.GateRefused) as caught:
            open_guard.read_regular_file("x", root=self.home, home=self.home, max_bytes=1)
        self.assertEqual(caught.exception.reason, "platform_unsupported")
        fs.open.assert_not_called()


class GuardTests(_Home):
    def setUp(self):
        super().setUp()
        self.path = self.write("settings")
        self.info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=0, st_nlink=1, st_dev=4, st_ino=8)
        self.fs = self.enterContext(mock.patch.object(open_guard, "os", wraps=os, sep=os.sep))
        self.fs.lstat.return_value = self.info
        self.fs.fstat.return_value = self.info
        self.fs.read.return_value = b""
        self.fs.close.return_value = None
        for target, result in (("_walk_flags", (1, 2)), ("_foreign", None), ("_real_denied", False)):
            self.enterContext(mock.patch.object(open_guard, target, return_value=result))

    @mock.patch.object(open_guard, "_open_walk", new=lambda *_: 42)
    def read(self, limit=5, **kwargs):
        return open_guard.read_regular_file(self.path, home=self.home, root=kwargs.get("root", self.home),
                                            max_bytes=limit)

    def test_negative_limit_refuses_before_filesystem_queries(self):
        with self.assertRaises(open_guard.GateRefused) as caught:
            self.read(-1)
        self.assertEqual(caught.exception.reason, "unreadable")
        self.fs.lstat.assert_not_called()

    def test_invalid_root_refuses_before_probing_a_file(self):
        for suffix in ("\0bad", "\u2603"):
            with self.subTest(suffix=ascii(suffix)), _limited_encoding(), self.assertRaises(open_guard.GateRefused) as c:
                self.read(root=self.home + suffix)
            self.assertEqual(c.exception.reason, "outside")
            self.fs.lstat.assert_not_called()

    def test_realpath_cannot_stand_in_for_path_encoding_checks(self):
        bad = os.path.join(self.home, "\u2603")
        with _limited_encoding():
            self.assertFalse(open_guard.inside_root(bad, self.home))
            self.assertFalse(open_guard.inside_root(os.path.join(bad, "file"), bad))
            self.assertFalse(open_guard.inside_root(None, self.home))

    def test_owner_read_permission_lost_after_open(self):
        self.fs.fstat.return_value = SimpleNamespace(**{**vars(self.info), "st_mode": stat.S_IFREG | 0o200})
        with self.assertRaises(open_guard.GateRefused) as caught:
            self.read()
        self.assertEqual(caught.exception.reason, "unreadable")
        self.fs.read.assert_not_called()
        self.fs.close.assert_called_once_with(42)

    def test_resolution_recursion_is_an_outside_refusal(self):
        self.fs.path.realpath.side_effect = RecursionError
        self.assertFalse(open_guard.inside_root(self.path, self.home))
        with self.assertRaises(open_guard.GateRefused) as caught:
            self.read()
        self.assertEqual(caught.exception.reason, "outside")

    def test_failed_deny_lookup_is_a_gate_refusal(self):
        for error in (OSError, ValueError, RecursionError):
            open_guard._real_denied.side_effect = error("sensitive")
            with self.subTest(error=error), self.assertRaises(open_guard.GateRefused) as caught:
                self.read()
            self.assertEqual(caught.exception.reason, "denied")
            self.fs.read.assert_not_called()

    def test_growing_file_reads_at_most_one_extra_byte_even_after_short_reads(self):
        self.fs.read.side_effect = [b"ab", b"cde", b"x"]
        with self.assertRaises(open_guard.GateRefused) as caught:
            self.read()
        self.assertEqual(caught.exception.reason, "unreadable")
        self.assertEqual(self.fs.read.call_args_list, [mock.call(42, n) for n in (6, 4, 1)])
        self.fs.close.assert_called_once_with(42)

    def test_zero_limit_probes_for_one_byte_only(self):
        self.assertEqual(self.read(0), b"")
        self.fs.read.assert_called_once_with(42, 1)

    def test_cleanup_error_does_not_replace_read_interruption(self):
        self.fs.read.side_effect = KeyboardInterrupt
        self.fs.close.side_effect = OSError("close failed")
        with self.assertRaises(KeyboardInterrupt):
            self.read()
        self.fs.close.assert_called_once_with(42)

    def test_close_failure_is_a_gate_refusal(self):
        self.fs.close.side_effect = OSError("sensitive")
        with self.assertRaises(open_guard.GateRefused) as caught:
            self.read()
        self.assertEqual(caught.exception.reason, "unreadable")
        self.fs.close.assert_called_once_with(42)

    def test_directory_cleanup_preserves_interruption(self):
        self.fs.open.side_effect = [10, SystemExit(3)]
        self.fs.close.side_effect = OSError("close failed")
        with self.assertRaises(SystemExit) as caught:
            open_guard._open_walk(os.sep + "file", 1, 2)
        self.assertEqual(caught.exception.code, 3)
        self.fs.close.assert_called_once_with(10)

    def test_walk_never_interprets_a_relative_path_as_rooted(self):
        self.fs.open.return_value = 20
        with self.assertRaises(OSError):
            open_guard._open_walk("relative", 1, 2)
        self.fs.open.assert_not_called()


class SettingsTests(_Home):
    def test_override_must_be_nameable_before_normalization(self):
        bad = os.path.join(self.home, "\u2603", os.pardir)
        self.write("settings.json")
        read = mock.Mock(return_value=b"{}")
        with _limited_encoding():
            rows = posture.inspect(self.home, {"CLAUDE_CONFIG_DIR": bad, "CODEX_HOME": bad}, lambda _: None, read)
        for row, key in zip(rows, ("CLAUDE_CONFIG_DIR", "CODEX_HOME")):
            self.assertEqual(row["status"], "unparseable")
            self.assertIn(key, row["note"])
        read.assert_not_called()

    def test_unnameable_executable_does_not_imply_installation(self):
        for mark in ("\0", "\u2603"):
            with self.subTest(mark=ascii(mark)), _limited_encoding():
                rows = posture.inspect(self.home, {}, lambda name: os.path.join(self.home, name + mark))
                self.assertEqual([row["status"] for row in rows], ["not_detected"] * 4)

    def test_reader_failure_is_local_and_its_message_is_private(self):
        self.write(".claude", "settings.json")
        self.write(".gemini", "settings.json")
        for error in (OSError, ValueError, RecursionError):
            read = mock.Mock(side_effect=[error("sensitive"), b'{"usageStatisticsEnabled":false}'])
            with self.subTest(error=error):
                rows = posture.inspect(self.home, {}, lambda _: None, read)
                self.assertEqual(rows[0]["status"], "unparseable")
                self.assertEqual(rows[2]["status"], "hardened")
                self.assertNotIn("sensitive", json.dumps(rows))
        with self.assertRaises(KeyboardInterrupt):
            posture.inspect(self.home, {}, lambda _: None, mock.Mock(side_effect=KeyboardInterrupt))

    def test_posture_refuses_numeric_overflow_in_json_and_jsonc(self):
        self.write(".claude", "settings.json")
        self.write(".gemini", "settings.json")
        rows = posture.inspect(self.home, {}, lambda _: None, lambda *_: b'{"extra":[1e9999]}')
        for row in (rows[0], rows[2]):
            self.assertEqual((row["status"], row["signals"]), ("unparseable", []))

    def test_import_rejects_nonfinite_json_in_any_field(self):
        for literal in (b"NaN", b"Infinity", b"-Infinity", b"1e9999", b"-1e9999"):
            with self.subTest(literal=literal):
                data = b'{"model":"atlas","extra":[' + literal + b"]}"
                self.assertIsNone(import_._parse(data, "json"))
        self.assertEqual(import_._parse(b'{"model":"atlas","extra":1.25}', "json"), {"model": "atlas"})

    def test_import_parser_enforces_byte_limit_and_input_type(self):
        with mock.patch.object(import_, "_MAX_BYTES", 2):
            for data in (b"{} ", bytearray(b"{}")):
                with self.subTest(data=data):
                    self.assertIsNone(import_._parse(data, "json"))
            self.assertEqual(import_._parse(b"{}", "json"), {})

    def test_path_resolution_failure_does_not_abort_other_adapters_or_import(self):
        self.write(".claude", "settings.json")
        read = mock.Mock(return_value=b"{}")
        with mock.patch.object(deny, "is_denied", side_effect=RecursionError("sensitive")):
            rows = posture.inspect(self.home, {}, lambda _: None, read)
        self.assertEqual([row["status"] for row in rows], ["unparseable"] * 3 + ["not_detected"])
        self.assertNotIn("sensitive", json.dumps(rows))
        read.assert_not_called()
        for error in (ValueError, RecursionError):
            out = io.StringIO()
            with mock.patch.object(import_, "is_denied", side_effect=error("sensitive")):
                status = import_.command(out, source="claude", dry_run=True, home=self.home)
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(out.getvalue())["code"], "filesystem_error")
            self.assertNotIn("sensitive", out.getvalue())

    def test_import_drops_only_unrepresentable_folders(self):
        with _limited_encoding():
            result = import_._pick({"projects": {"/work/\u2603": {}, "/work/app": {}}})
        self.assertEqual(result, {"folders": [{"path": "/work/app", "trust": "user_choice"}]})

    def test_secret_collection_stops_at_overflow(self):
        found = set()
        with mock.patch.object(import_, "_SECRET_CAP", 2):
            import_._collect_secrets({"env": ["a", "b", "c", "d", "e"]}, False, found)
            self.assertEqual(len(found), 3)
            self.assertEqual(import_._pick({"env": ["a", "b", "c"], "projects": {"/work": {}}}), {})

    def test_short_secret_inside_folder_is_withheld(self):
        data = {"password": "red-fox", "projects": {"/work/red-fox/src": {}, "/work/app": {}}}
        self.assertEqual(import_._pick(data), {"folders": [{"path": "/work/app", "trust": "user_choice"}]})


class ConfigTests(unittest.TestCase):
    def test_flat_toml_rejects_long_keys_before_parser_work(self):
        dotted = ".".join(["a", "'b'", '"c"'] * 30)
        for text in (dotted + " = true", "[" + dotted + "]", '"network.egress" = {' + dotted + " = 1}"):
            with self.subTest(prefix=text[0]), mock.patch.object(config.tomllib, "loads", return_value={}) as loads:
                with self.assertRaises(config.ConfigError):
                    config.load_layer_text(text, "toml")
                loads.assert_not_called()
        layer = '"network.egress" = "ask" # ' + dotted
        self.assertEqual(dict(config.load_layer_text(layer, "toml")), {"network.egress": "ask"})

    def test_snapshot_does_not_expose_writable_instance_dictionaries(self):
        session = config.ConfigSession(user={config.PROPOSALS: False})
        view = session.snapshot()
        for record in (view, view.cells[config.PROPOSALS], config.KEYS[config.PROPOSALS], config.NO_POLICY):
            with self.subTest(record=type(record).__name__):
                with self.assertRaises(TypeError):
                    vars(record)
        self.assertIs(session.snapshot().value(config.PROPOSALS), False)

    def test_effective_lookup_rejects_key_subclasses(self):
        class Alias(str):
            pass

        state = config.effective_config()
        with self.assertRaises(config.ConfigError):
            state.value(Alias(config.PROPOSALS))

    def test_invalid_string_collections_fail_closed(self):
        for other in (None, 1, bytearray(), memoryview(b"")):
            with self.subTest(other=other):
                self.assertEqual(value_rule.model_value("atlas", other), value_rule.WITHHELD)
                self.assertEqual(value_rule.mode_value("never", other), value_rule.UNKNOWN)

    def test_mode_allowlist_requires_exact_strings(self):
        class AnyWord(str):
            def __eq__(self, other):
                return True

        self.assertEqual(value_rule.mode_value("made-up", [AnyWord("never")]), value_rule.UNKNOWN)
        self.assertEqual(value_rule.mode_value("never", ["never", None]), value_rule.UNKNOWN)
        self.assertEqual(value_rule.mode_value("never", iter(["never"])), "never")


class UpTests(unittest.TestCase):
    def command(self, runner, *, path="control.sock", wait=None, checks=None):
        out = io.StringIO()
        with mock.patch.object(up, "sys", SimpleNamespace(platform="linux")), \
                mock.patch.object(up, "socket_path", return_value=path):
            status = up.command(out=out, report={"checks": checks or []}, runner=runner,
                                socket_wait=wait or (lambda *_: True))
        self.assertEqual(status, up.EXIT_REFUSED)
        return json.loads(out.getvalue())

    def test_blank_or_nul_check_ids_stop_service_start(self):
        for name in ("", " \t", "daemon.socket\0"):
            runner = mock.Mock(return_value=0)
            with self.subTest(name=name):
                answer = self.command(runner, checks=[{"id": name, "state": "ok"}])
                self.assertEqual(answer["code"], "doctor_failed")
                runner.assert_not_called()

    def test_no_absolute_search_directory_never_runs_with_empty_path(self):
        for path in ("", os.pathsep.join([".", "relative", ""])):
            with self.subTest(path=path), mock.patch.dict(os.environ, PATH=path), \
                    mock.patch.object(up.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
                answer = self.command(up.run_systemctl)
                self.assertEqual(answer["code"], "systemctl_failed")
                run.assert_not_called()

    def test_systemctl_does_not_iterate_a_string_as_arguments(self):
        class Text(str):
            def __iter__(self):
                return iter(up.RELOAD)

        with mock.patch.object(up.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            with self.assertRaises(ValueError):
                up.run_systemctl(Text("ignored"))
            run.assert_not_called()

    def test_default_runner_does_not_coerce_false_or_fractional_status_to_zero(self):
        self.enterContext(mock.patch.dict(os.environ, PATH=os.path.abspath(os.curdir)))
        for status in (False, 0.5, "0"):
            with self.subTest(kind=type(status).__name__), mock.patch.object(up.subprocess, "run") as run:
                run.return_value.returncode = status
                self.assertEqual(self.command(up.run_systemctl)["code"], "systemctl_failed")
                self.assertEqual(run.call_count, 1)

    def test_unprintable_runner_results_are_one_json_refusal(self):
        class BadResult:
            def __str__(self):
                raise ValueError("unprintable")

        for result in (BadResult(), 10 ** 5000):
            answer = self.command(mock.Mock(return_value=result))
            self.assertEqual(answer["code"], "systemctl_failed")
            self.assertEqual(answer["command"], list(up.RELOAD))

    def test_unprintable_errors_preserve_the_stage_and_exception_type(self):
        class Broken(Exception):
            def __str__(self):
                raise RuntimeError("cannot format")

        for stage in ("systemctl_failed", "unconfirmed"):
            runner = mock.Mock(return_value=0, side_effect=Broken() if stage == "systemctl_failed" else None)
            with self.subTest(stage=stage):
                answer = self.command(runner, wait=mock.Mock(side_effect=Broken()))
                self.assertEqual(answer["code"], stage)
                self.assertIn("Broken", answer["detail"])

    def test_invalid_socket_names_stop_before_service_start_or_wait(self):
        for path in ("", "bad\0name", "bad\u2603", None, b"socket"):
            with self.subTest(path=ascii(path)), _limited_encoding():
                runner, wait = mock.Mock(return_value=0), mock.Mock(return_value=True)
                answer = self.command(runner, path=path, wait=wait)
                self.assertEqual(answer["code"], "unconfirmed")
                runner.assert_not_called()
                wait.assert_not_called()

    def test_wait_without_unix_socket_support_returns_false(self):
        sockets = SimpleNamespace(socket=mock.Mock(), SOCK_STREAM=1)
        with mock.patch.dict(sys.modules, socket=sockets):
            self.assertFalse(up.wait_for_socket("control.sock", 1))
        sockets.socket.assert_not_called()

    def test_wait_rejects_invalid_names_without_connecting(self):
        with mock.patch.object(up, "_try_connect", return_value=True) as connect, _limited_encoding():
            for path in ("", "bad\0name", "bad\u2603", None, b"socket"):
                with self.subTest(path=ascii(path)):
                    self.assertFalse(up.wait_for_socket(path, 2))
            connect.assert_not_called()

    def test_socket_cleanup_does_not_swallow_interruption(self):
        sockets = mock.Mock()
        sock = sockets.socket.return_value
        sock.connect.side_effect = KeyboardInterrupt
        sock.close.side_effect = OSError("close failed")
        with self.assertRaises(KeyboardInterrupt):
            up._try_connect(sockets, "control.sock", 1)
        sock.close.assert_called_once_with()
        sock.connect.side_effect = None
        with self.assertRaises(OSError):
            up._try_connect(sockets, "control.sock", 1)


if __name__ == "__main__":
    unittest.main()
