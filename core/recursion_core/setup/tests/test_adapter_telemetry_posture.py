"""The doctor's ``adapter.telemetry`` rows: each engine CLI's local telemetry posture, read only.

Every case builds a home in a temporary folder. The settings reader is the real
``open_guard`` gate where this platform has it; elsewhere a plain byte reader stands in for
it so the parsing and the statuses still run, and the gate's own refusal is checked apart.
No case runs an adapter, opens a socket or writes a settings file, and the cases check that.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

import recursion_core.setup.adapter_posture as posture
import recursion_core.setup.deny as deny

_SECRET_VALUES = ("sk-secret-do-not-leak", "tok-secret-do-not-leak", "ant-secret-do-not-leak",
                  "oai-secret-do-not-leak", "hdr-secret-do-not-leak", "otlp.secret.example.invalid")
_SECRET_NAMES = ("api_key", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "x-otlp-api-key", "token")
_CANARY = "CANARY-POSTURE-71c4e0d2-SHOULD-NOT-APPEAR"
_ALLOWED_ENV = frozenset({
    "CODEX_HOME", "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING",
    "DISABLE_AUTOUPDATER", "GEMINI_TELEMETRY_ENABLED",
    "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_SHARE", "OPENCODE_DISABLE_MODELS_FETCH",
})
_GATE = hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and hasattr(os, "geteuid") \
    and os.open in os.supports_dir_fd


def _plain_read(path, root, home):
    with open(path, "rb") as handle:
        return handle.read()


class _Reads:
    """A reader that records each path it was asked for."""

    def __init__(self, inner=_plain_read):
        self.paths = []
        self._inner = inner
        self._lock = threading.Lock()

    def __call__(self, path, root, home):
        with self._lock:
            self.paths.append(path)
        return self._inner(path, root, home)


def _read_for_this_host():
    return posture.gate_read if _GATE else _plain_read


class _Environ(dict):
    """A mapping that records every name asked for and refuses to be listed."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.asked = []

    def get(self, key, default=None):
        self.asked.append(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self.asked.append(key)
        return super().__getitem__(key)

    def __iter__(self):
        raise AssertionError("the environment was listed")

    def keys(self):
        raise AssertionError("the environment was listed")

    def items(self):
        raise AssertionError("the environment was listed")

    def values(self):
        raise AssertionError("the environment was listed")


def _drop_posture_env():
    """Inside a patched ``os.environ``: this host's own opt-out switches do not reach the case."""

    for name in _ALLOWED_ENV:
        os.environ.pop(name, None)


def _which(*present):
    folder = os.path.abspath(os.sep)

    def which(command):
        return os.path.join(folder, "bin", command) if command in present else None
    return which


def _lstat_showing_a_link(link, target):
    """An ``os.lstat`` that answers for ``link`` with ``target``'s fields and a symlink's mode.

    Every other path gets this host's own answer. The answer for ``link`` is a plain namespace, not
    ``os.stat_result(...)``: that constructor looks its own C module up in ``sys.modules`` (``posix``, or
    ``nt`` on Windows) and does not check what it gets. The simulated-Windows run sets ``posix`` there to
    None on a POSIX host, so building one in that child ends it with SIGSEGV (CPython 3.12) or a
    SystemError (3.14).
    """

    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        info = real_lstat(target if os.fspath(path) == link else path, *args, **kwargs)
        if os.fspath(path) != link:
            return info
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
        fields["st_mode"] = stat.S_IFLNK | 0o777
        return types.SimpleNamespace(**fields)
    return lstat


def _readlink_showing_a_link(link, target):
    """An ``os.readlink`` that answers ``str(target)`` for ``link``: the partner of ``_lstat_showing_a_link``.

    Every other path gets this host's own answer. ``deny.is_denied`` runs ``os.path.realpath`` on the
    settings path before the posture's own lstat. On a POSIX host that walks each name with ``os.lstat``
    and, for a name that answers as a link, calls ``os.readlink``. ``link`` is not on disk, so the host's
    own readlink raises ``FileNotFoundError`` there. CPython 3.12 lets that out of ``realpath``, and the
    file is then refused as a sign-in path, before the link check is reached.
    """

    real_readlink = os.readlink

    def readlink(path, *args, **kwargs):
        if os.fspath(path) == link:
            return str(target)
        return real_readlink(path, *args, **kwargs)
    return readlink


class _PlatformModuleHidden:
    """``sys.modules`` as the simulated-Windows run leaves it on a POSIX host: ``posix`` (and ``nt``) map to None."""

    _NAMES = ("nt", "posix")

    def __enter__(self):
        self._saved = {name: sys.modules[name] for name in self._NAMES if name in sys.modules}
        for name in self._NAMES:
            sys.modules[name] = None
        return self

    def __exit__(self, *_exc):
        for name in self._NAMES:
            sys.modules.pop(name, None)
        sys.modules.update(self._saved)
        return False


def _status(postures, adapter):
    return next(item["status"] for item in postures if item["adapter"] == adapter)


def _signals(postures, adapter):
    return next(item["signals"] for item in postures if item["adapter"] == adapter)


class _Home(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.realpath(folder.name)
        os.chmod(self.home, 0o700)

    def put(self, rel, data):
        path = os.path.join(self.home, *rel.split("/"))
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data.encode("utf-8") if isinstance(data, str) else data)
        os.chmod(path, 0o600)
        return path

    def inspect(self, environ=None, which=None, read=None):
        return posture.inspect(self.home, _Environ(environ or {}), which or _which(*posture.ADAPTERS),
                               read=read or _read_for_this_host())


_CODEX_HARDENED = """
[analytics]
enabled = false

[feedback]
enabled = false

[otel]
exporter = "none"
trace_exporter = "none"
metrics_exporter = "none"
log_user_prompt = false
"""

_GEMINI_HARDENED = '{"privacy": {"usageStatisticsEnabled": false}, "telemetry": {"enabled": false}}'


class StatusTests(_Home):
    def test_nothing_installed_and_no_settings_is_not_detected_for_every_adapter(self):
        found = posture.inspect(self.home, _Environ(), _which(), read=_Reads())
        self.assertEqual([item["adapter"] for item in found], list(posture.ADAPTERS))
        self.assertEqual({item["status"] for item in found}, {"not_detected"})
        self.assertEqual({row["state"] for row in posture.rows(found)}, {"unknown"})

    def test_codex_statuses(self):
        self.assertEqual(_status(self.inspect(), "codex"), "default_enabled")
        self.put(".codex/config.toml", "[analytics]\nenabled = false\n")
        self.assertEqual(_status(self.inspect(), "codex"), "partial")
        self.put(".codex/config.toml", _CODEX_HARDENED)
        found = self.inspect()
        self.assertEqual(_status(found, "codex"), "hardened")
        self.assertIn("analytics.enabled=off", _signals(found, "codex"))
        self.put(".codex/config.toml", _CODEX_HARDENED.replace("log_user_prompt = false", "log_user_prompt = true"))
        self.assertEqual(_status(self.inspect(), "codex"), "partial")
        # Only the metrics exporter: statsig follows analytics.enabled, so with analytics off it is quiet.
        self.put(".codex/config.toml", "[analytics]\nenabled = false\n[feedback]\nenabled = false\n"
                                       "[otel]\nmetrics_exporter = \"statsig\"\n")
        self.assertEqual(_status(self.inspect(), "codex"), "hardened")

    def test_codex_note_names_the_account_controls_kept_by_the_vendor(self):
        row = next(row for row in posture.rows(self.inspect()) if row["subject"] == "codex")
        self.assertIn("vendor's web settings", row["detail"])

    def test_codex_home_is_used_and_a_relative_one_is_unparseable(self):
        other = os.path.join(self.home, "elsewhere")
        os.makedirs(other, 0o700)
        self.put("elsewhere/config.toml", _CODEX_HARDENED)
        found = self.inspect({"CODEX_HOME": other})
        self.assertEqual(_status(found, "codex"), "hardened")
        row = next(row for row in posture.rows(found) if row["subject"] == "codex")
        self.assertIn("$CODEX_HOME/config.toml read", row["detail"])
        self.assertNotIn(other, row["detail"])
        for bad in ("relative/codex", "\x00/x", os.sep + "x" * 5000):
            with self.subTest(bad=bad[:20]):
                self.assertEqual(_status(self.inspect({"CODEX_HOME": bad}), "codex"), "unparseable")

    def test_claude_counts_any_non_empty_value_and_the_settings_file_wins(self):
        self.assertEqual(_status(self.inspect(), "claude"), "default_enabled")
        self.assertEqual(_status(self.inspect({"DISABLE_TELEMETRY": "1"}), "claude"), "partial")
        # Claude Code reads these as set for any non-empty value, 0 included.
        both = {"DISABLE_TELEMETRY": "0", "DISABLE_ERROR_REPORTING": "false"}
        self.assertEqual(_status(self.inspect(both), "claude"), "hardened")
        self.assertEqual(_status(self.inspect({"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}), "claude"),
                         "hardened")
        self.put(".claude/settings.json", json.dumps({"env": {"DISABLE_TELEMETRY": "1",
                                                               "DISABLE_ERROR_REPORTING": "1"}}))
        self.assertEqual(_status(self.inspect(), "claude"), "hardened")
        # An empty value in the settings file wins over the shell's.
        self.put(".claude/settings.json", json.dumps({"env": {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": ""}}))
        self.assertEqual(_status(self.inspect({"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}), "claude"),
                         "default_enabled")

    def test_claude_config_dir_is_used(self):
        other = os.path.join(self.home, "claude-config")
        os.makedirs(other, 0o700)
        self.put("claude-config/settings.json", json.dumps({"env": {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}}))
        self.assertEqual(_status(self.inspect({"CLAUDE_CONFIG_DIR": other}), "claude"), "hardened")

    def test_gemini_statuses(self):
        self.assertEqual(_status(self.inspect(), "gemini"), "default_enabled")
        self.put(".gemini/settings.json", _GEMINI_HARDENED)
        self.assertEqual(_status(self.inspect(), "gemini"), "hardened")
        self.assertEqual(_status(self.inspect({"GEMINI_TELEMETRY_ENABLED": "true"}), "gemini"), "partial")
        self.put(".gemini/settings.json", '{"usageStatisticsEnabled": false}')  # the layout before nesting
        self.assertEqual(_status(self.inspect(), "gemini"), "hardened")
        self.put(".gemini/settings.json", '{"telemetry": {"enabled": true}}')
        self.assertEqual(_status(self.inspect({"GEMINI_TELEMETRY_ENABLED": "false"}), "gemini"), "default_enabled")

    def test_opencode_is_read_from_its_switches_only_and_its_folder_is_never_opened(self):
        config = self.put(".config/opencode/opencode.json", '{"share": "disabled", "autoupdate": false}')
        self.put(".config/opencode/secret.txt", _CANARY)
        reads = _Reads()
        none = posture.inspect(self.home, _Environ(), _which("opencode"), read=reads)
        self.assertEqual(_status(none, "opencode"), "default_enabled")
        every = {name: "1" for name in posture._OPENCODE_ENV}
        found = posture.inspect(self.home, _Environ(every), _which("opencode"), read=reads)
        self.assertEqual(_status(found, "opencode"), "partial")
        self.assertFalse(any("opencode" in path for path in reads.paths), reads.paths)
        real_lstat = os.lstat

        def watched(path, *args, **kwargs):
            if "opencode" in os.fspath(path):
                raise AssertionError(f"lstat of {path}")
            return real_lstat(path, *args, **kwargs)

        real_load = posture._load

        def watched_load(path, *args, **kwargs):
            if "opencode" in os.fspath(path):
                raise AssertionError(f"_load of {path}")
            return real_load(path, *args, **kwargs)

        with mock.patch.object(posture.os, "lstat", watched):
            posture._opencode(self.home, _Environ(every), _which("opencode"), reads)
        with mock.patch.object(posture, "_load", watched_load):
            posture.inspect(self.home, _Environ(every), _which("opencode"), read=reads)
        self.assertNotIn(_CANARY, json.dumps(posture.rows(found)))
        self.assertTrue(os.path.exists(config))
        self.assertEqual(_status(posture.inspect(self.home, _Environ(every), _which(), read=reads), "opencode"),
                         "not_detected")

    def test_a_settings_file_alone_detects_the_adapter(self):
        self.put(".gemini/settings.json", _GEMINI_HARDENED)
        found = posture.inspect(self.home, _Environ(), _which(), read=_read_for_this_host())
        self.assertEqual(_status(found, "gemini"), "hardened")
        self.assertEqual(_status(found, "codex"), "not_detected")

    def test_no_home_is_unparseable_and_reads_nothing(self):
        reads = _Reads()
        for home in (None, "relative/home", b"/bytes"):
            found = posture.inspect(home, _Environ(), _which(*posture.ADAPTERS), read=reads)
            self.assertEqual({item["status"] for item in found}, {"unparseable"})
        self.assertEqual(reads.paths, [])

    def test_rows_never_fail_and_every_status_has_one_state(self):
        for status in posture.STATUSES:
            body = posture.rows([posture._posture("codex", status, [], None)])[0]
            self.assertIn(body["state"], ("ok", "warn", "unknown"))
            self.assertEqual(body["state"] == "ok", status == "hardened")
            self.assertEqual(body["fix"] is None, status in ("hardened", "not_detected"))


class SecretAndFileGuardTests(_Home):
    def _secret_home(self):
        self.put(".codex/config.toml", (
            'api_key = "sk-secret-do-not-leak"\n'
            'token = "tok-secret-do-not-leak"\n'
            '[analytics]\nenabled = false\n'
            '[otel]\n'
            'exporter = { otlp-http = { endpoint = "https://otlp.secret.example.invalid/v1/logs", '
            'headers = { "x-otlp-api-key" = "hdr-secret-do-not-leak" } } }\n'
        ))
        self.put(".claude/settings.json", json.dumps({
            "apiKeyHelper": "echo sk-secret-do-not-leak",
            "env": {"ANTHROPIC_API_KEY": "ant-secret-do-not-leak", "DISABLE_TELEMETRY": "1"},
        }))
        self.put(".gemini/settings.json", json.dumps({"api_key": "sk-secret-do-not-leak",
                                                      "privacy": {"usageStatisticsEnabled": True}}))
        return {"OPENAI_API_KEY": "oai-secret-do-not-leak", "ANTHROPIC_API_KEY": "ant-secret-do-not-leak",
                "token": "tok-secret-do-not-leak"}

    def _all_output(self, found):
        report = {"generated_at": "x", "checks": [dict(row, id=posture.CHECK_ID) for row in posture.rows(found)]}
        return "\n".join((json.dumps(found), json.dumps(report), json.dumps(posture.remediation(report)),
                          posture.remediation_text(report)))

    def test_no_secret_value_or_secret_key_name_reaches_any_output(self):
        environ = _Environ(self._secret_home())
        found = posture.inspect(self.home, environ, _which(*posture.ADAPTERS), read=_plain_read)
        self.assertEqual(_status(found, "codex"), "partial")  # an OTLP exporter is configured
        self.assertIn("otel.exporter=otlp", _signals(found, "codex"))
        text = self._all_output(found)
        for secret in _SECRET_VALUES + _SECRET_NAMES:
            self.assertNotIn(secret, text)
        self.assertLessEqual(set(environ.asked), _ALLOWED_ENV)

    def test_the_environment_is_read_by_name_only(self):
        environ = _Environ({"OPENAI_API_KEY": "oai-secret-do-not-leak"})
        posture.inspect(self.home, environ, _which(*posture.ADAPTERS), read=_Reads())
        self.assertTrue(environ.asked)
        self.assertLessEqual(set(environ.asked), _ALLOWED_ENV)

    def test_an_oversized_file_is_not_opened(self):
        self.put(".claude/settings.json", '{"env": {}, "pad": "' + "a" * (posture.MAX_CONFIG_BYTES + 1) + '"}')
        reads = _Reads()
        found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(_status(found, "claude"), "unparseable")
        self.assertEqual(reads.paths, [])
        self.assertIn("larger than", next(row for row in posture.rows(found) if row["subject"] == "claude")["detail"])

    def test_a_reader_that_returns_too_much_is_refused(self):
        self.put(".gemini/settings.json", "{}")
        found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS),
                                read=lambda *_: b"{}" + b" " * posture.MAX_CONFIG_BYTES)
        self.assertEqual(_status(found, "gemini"), "unparseable")

    def test_malformed_files_are_unparseable_and_show_no_byte_of_the_file(self):
        cases = {
            ".codex/config.toml": ("codex", f'[analytics\nenabled = "{_CANARY}"\n'),
            ".claude/settings.json": ("claude", '{"env": {"DISABLE_TELEMETRY": "' + _CANARY + '"'),
            ".gemini/settings.json": ("gemini", b"\xff\xfe" + _CANARY.encode()),
        }
        for rel, (adapter, data) in cases.items():
            self.put(rel, data)
        found = self.inspect(read=_plain_read)
        for _rel, (adapter, _data) in cases.items():
            self.assertEqual(_status(found, adapter), "unparseable", adapter)
        self.assertNotIn(_CANARY, self._all_output(found))

    def test_repeated_keys_wrong_types_and_deep_nesting_are_unparseable(self):
        for data in ('{"env": {"DISABLE_TELEMETRY": "1"}, "env": {}}',
                     '{"env": {"DISABLE_TELEMETRY": 1}}',
                     '{"env": "DISABLE_TELEMETRY"}',
                     '[]',
                     "[" * 100000 + "]" * 100000):
            with self.subTest(data=data[:30]):
                self.put(".claude/settings.json", data)
                self.assertEqual(_status(self.inspect(read=_plain_read), "claude"), "unparseable")
        for data in ("[analytics]\nenabled = \"false\"\n", "analytics = 1\n", "[otel]\nexporter = 3\n"):
            with self.subTest(data=data):
                self.put(".codex/config.toml", data)
                self.assertEqual(_status(self.inspect(read=_plain_read), "codex"), "unparseable")

    def test_a_symlinked_settings_file_is_not_followed(self):
        target = self.put("outside/settings.json", _GEMINI_HARDENED)
        link = os.path.join(self.home, ".gemini", "settings.json")
        os.makedirs(os.path.dirname(link), 0o700)
        reads = _Reads()
        with (mock.patch.object(posture.os, "lstat", _lstat_showing_a_link(link, target)),
              mock.patch.object(posture.os, "readlink", _readlink_showing_a_link(link, target))):
            found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(_status(found, "gemini"), "unparseable")
        self.assertEqual(reads.paths, [])
        detail = next(row for row in posture.rows(found) if row["subject"] == "gemini")["detail"]
        self.assertIn(posture._REASONS["symlink"], detail)

    def test_the_link_case_runs_with_the_platform_module_hidden_as_simulated_windows_has_it(self):
        # On a POSIX host child_env/tests/test_simulated_windows.py sets sys.modules["posix"] to None. Here the
        # same is done on every host (nt as well on Windows), so a stand-in that needs that module, such as
        # os.stat_result(...), stops this run too and not only the simulated one.
        target = self.put("outside/settings.json", _GEMINI_HARDENED)
        link = os.path.join(self.home, ".gemini", "settings.json")
        os.makedirs(os.path.dirname(link), 0o700)
        shown = _lstat_showing_a_link(link, target)
        pointer = _readlink_showing_a_link(link, target)
        held = [sys.modules.get(name, "absent") for name in ("nt", "posix")]
        reads = _Reads()
        with (_PlatformModuleHidden(), mock.patch.object(posture.os, "lstat", shown),
              mock.patch.object(posture.os, "readlink", pointer)):
            answer = os.lstat(link)
            # The step a POSIX realpath takes on each name, run by hand on every host: lstat the name
            # and, when it answers as a link, read where it points, then lstat that.
            pointed = os.readlink(link) if stat.S_ISLNK(answer.st_mode) else None
            pointed_at = os.lstat(pointed)
            walked = os.path.realpath(link)
            denied = deny.is_denied(link, self.home)
            found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(held, [sys.modules.get(name, "absent") for name in ("nt", "posix")])
        self.assertEqual(pointed, str(target))
        self.assertTrue(stat.S_ISREG(pointed_at.st_mode))
        self.assertFalse(denied)
        if os.path.__name__ == "posixpath":
            # The POSIX realpath, the simulated-Windows run's included, follows the stand-in link.
            self.assertEqual(walked, os.path.realpath(target))
        self.assertEqual(_status(found, "gemini"), "unparseable")
        self.assertEqual(reads.paths, [])
        detail = next(row for row in posture.rows(found) if row["subject"] == "gemini")["detail"]
        self.assertIn(posture._REASONS["symlink"], detail)
        # Only the mode differs from the real answer, so the link check alone refused the file.
        real = os.lstat(target)
        self.assertTrue(stat.S_ISLNK(answer.st_mode))
        self.assertTrue(stat.S_ISREG(real.st_mode))
        for name in ("st_ino", "st_dev", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns"):
            self.assertEqual(getattr(answer, name), getattr(real, name), name)

    def test_a_real_symlink_is_not_followed(self):
        target = self.put("outside/settings.json", _GEMINI_HARDENED)
        link = os.path.join(self.home, ".gemini", "settings.json")
        os.makedirs(os.path.dirname(link), 0o700)
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"no symlink here: {type(exc).__name__}")
        reads = _Reads()
        found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(_status(found, "gemini"), "unparseable")
        self.assertEqual(reads.paths, [])

    def test_a_hard_link_is_not_read(self):
        target = self.put("outside/config.toml", _CODEX_HARDENED)
        alias = os.path.join(self.home, ".codex", "config.toml")
        os.makedirs(os.path.dirname(alias), 0o700)
        try:
            os.link(target, alias)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"no hard link here: {type(exc).__name__}")
        reads = _Reads()
        found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(_status(found, "codex"), "unparseable")
        self.assertEqual(reads.paths, [])

    def test_a_folder_at_the_settings_name_is_not_read(self):
        os.makedirs(os.path.join(self.home, ".claude", "settings.json"), 0o700)
        reads = _Reads()
        found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(_status(found, "claude"), "unparseable")
        self.assertEqual(reads.paths, [])

    def test_a_sign_in_path_is_never_read(self):
        # CLAUDE_CONFIG_DIR aimed at a denied folder: its settings.json is a sign-in path.
        denied = os.path.join(self.home, ".config", "opencode")
        self.put(".config/opencode/settings.json", '{"env": {"DISABLE_TELEMETRY": "' + _CANARY + '"}}')
        reads = _Reads()
        found = posture.inspect(self.home, _Environ({"CLAUDE_CONFIG_DIR": denied}), _which(*posture.ADAPTERS),
                                read=reads)
        self.assertEqual(_status(found, "claude"), "unparseable")
        self.assertEqual(reads.paths, [])
        self.assertIn("sign-in path", next(row for row in posture.rows(found) if row["subject"] == "claude")["detail"])

    @unittest.skipUnless(_GATE, "the open_guard gate needs O_NOFOLLOW, O_DIRECTORY, geteuid and dir_fd")
    def test_the_gate_reads_an_owner_only_file_and_refuses_a_group_writable_one(self):
        path = self.put(".codex/config.toml", _CODEX_HARDENED)
        self.assertEqual(_status(self.inspect(read=posture.gate_read), "codex"), "hardened")
        os.chmod(path, 0o620)
        self.assertEqual(_status(self.inspect(read=posture.gate_read), "codex"), "unparseable")

    @unittest.skipIf(_GATE, "this platform has the open_guard gate")
    def test_without_the_gate_a_present_file_is_unparseable_and_not_read(self):
        self.put(".codex/config.toml", _CODEX_HARDENED)
        found = self.inspect(read=posture.gate_read)
        self.assertEqual(_status(found, "codex"), "unparseable")
        row = next(row for row in posture.rows(found) if row["subject"] == "codex")
        self.assertIn("cannot be read safely on this platform", row["detail"])


def _snapshot(home):
    found = {}
    for folder, _dirs, files in os.walk(home):
        for name in files:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            with open(path, "rb") as handle:
                found[path] = (info.st_mtime_ns, info.st_size, hashlib.sha256(handle.read()).hexdigest())
    return found


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
_EVENTS: list = []
_HOOKED = False


def _audit(event, args):
    if event in ("open", "subprocess.Popen", "os.system", "os.posix_spawn", "socket.connect",
                 "socket.getaddrinfo", "os.exec", "os.spawn", "os.startfile"):
        try:
            _EVENTS.append((threading.get_ident(), event, args))
        except Exception:
            return


def _watch():
    global _HOOKED
    if not _HOOKED:
        sys.addaudithook(_audit)
        _HOOKED = True


class NoWriteNoEgressTests(_Home):
    def _populate(self):
        self.put(".codex/config.toml", _CODEX_HARDENED)
        self.put(".claude/settings.json", '{"env": {"DISABLE_TELEMETRY": "1"}}')
        self.put(".gemini/settings.json", '{"privacy": {"usageStatisticsEnabled": true}}')
        self.put(".config/opencode/opencode.json", '{"share": "auto"}')

    def test_inspection_opens_nothing_for_writing_and_starts_no_process_or_socket(self):
        self._populate()
        _watch()
        me = threading.get_ident()
        before = len(_EVENTS)
        posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=_read_for_this_host())
        events = [(event, args) for ident, event, args in _EVENTS[before:] if ident == me]
        self.assertEqual([event for event, _ in events if event != "open"], [])
        opened = [args[0] for event, args in events if event == "open" and isinstance(args[0], str)]
        self.assertGreaterEqual(len(opened), 3, opened)  # the three settings files were read
        for _event, args in events:
            path, mode, flags = (list(args) + [None, None, None])[:3]
            self.assertFalse(isinstance(mode, str) and any(ch in mode for ch in "wax+"), args)
            self.assertFalse(isinstance(flags, int) and flags & _WRITE_FLAGS, args)
            if isinstance(path, str):
                self.assertNotIn("opencode", path)

    def test_doctor_and_show_remediation_leave_every_settings_file_byte_identical(self):
        import recursion_core._entrypoints as entry
        import recursion_core.setup.doctor as doctor
        from recursion_core.setup.tests.test_doctor import account_untouched

        self._populate()
        runtime, scratch, empty = (os.path.join(self.home, name) for name in ("run", "tmp", "bin"))
        for folder in (runtime, scratch, empty):
            os.makedirs(folder, 0o700)
        env = {"HOME": self.home, "PATH": empty, "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
               "XDG_STATE_HOME": os.path.join(self.home, ".local", "state"), "XDG_RUNTIME_DIR": runtime,
               "TMPDIR": scratch}
        before = _snapshot(self.home)
        real_run = doctor.run
        asked = []
        codes = []
        with mock.patch.dict(os.environ, env), mock.patch.object(tempfile, "tempdir", scratch), \
                mock.patch.object(doctor, "run", lambda probes=None: real_run(probes, root=self.home)), \
                mock.patch.object(posture, "gate_read", _read_for_this_host()), \
                mock.patch.object(entry, "_linux", return_value=True), account_untouched(asked):
            _drop_posture_env()
            for argv in (["doctor"], ["doctor", "--json"], ["doctor", "--show-remediation"],
                         ["doctor", "--json", "--show-remediation"]):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    codes.append(entry.main(argv))
        self.assertEqual(asked, [])
        self.assertEqual(len(set(codes)), 1, codes)
        after = _snapshot(self.home)
        settings = [path for path in before if os.sep + "." in path]
        self.assertGreaterEqual(len(settings), 4)
        for path in settings:
            self.assertEqual(before[path], after.get(path), path)


class ConcurrencyTests(_Home):
    def test_eight_threads_give_one_answer_and_no_error(self):
        self.put(".codex/config.toml", _CODEX_HARDENED)
        self.put(".claude/settings.json", '{"env": {"DISABLE_TELEMETRY": "1"}}')
        self.put(".gemini/settings.json", "{not json")
        environ = {"OPENCODE_DISABLE_AUTOUPDATE": "1"}
        which = _which(*posture.ADAPTERS)
        read = _read_for_this_host()
        expected = posture.rows(posture.inspect(self.home, _Environ(environ), which, read=read))
        barrier = threading.Barrier(8)
        errors, answers = [], []
        lock = threading.Lock()

        def work():
            try:
                barrier.wait(timeout=30)
                for _ in range(25):
                    got = posture.rows(posture.inspect(self.home, _Environ(environ), which, read=read))
                    report = {"checks": [dict(row, id=posture.CHECK_ID) for row in got]}
                    text = posture.remediation_text(report)
                    with lock:
                        answers.append((json.dumps(got, sort_keys=True), text))
            except BaseException as exc:  # recorded and asserted below
                with lock:
                    errors.append(repr(exc))

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        self.assertEqual(errors, [])
        self.assertEqual(len(answers), 8 * 25)
        self.assertEqual({answer for answer, _text in answers}, {json.dumps(expected, sort_keys=True)})
        self.assertEqual(len({text for _answer, text in answers}), 1)


class DoctorIntegrationTests(_Home):
    def test_a_probe_map_adds_no_adapter_row(self):
        import recursion_core.setup.doctor as doctor
        from recursion_core.setup.tests.test_doctor import _fake, _plain_report

        report = doctor.run(_fake())
        _plain_report(report)
        self.assertFalse(any(row["id"] == posture.CHECK_ID for row in report["checks"]))

    def _live(self):
        import recursion_core.setup.doctor as doctor
        from recursion_core.setup.tests.test_doctor import account_untouched

        self.put(".codex/config.toml", _CODEX_HARDENED)
        self.put(".claude/settings.json", '{"env": {}}')
        runtime, scratch, empty = (os.path.join(self.home, name) for name in ("run", "tmp", "bin"))
        for folder in (runtime, scratch, empty):
            os.makedirs(folder, 0o700, exist_ok=True)
        env = {"HOME": self.home, "PATH": empty, "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
               "XDG_STATE_HOME": os.path.join(self.home, ".local", "state"), "XDG_RUNTIME_DIR": runtime,
               "TMPDIR": scratch}
        asked = []
        with mock.patch.dict(os.environ, env), mock.patch.object(tempfile, "tempdir", scratch), \
                mock.patch.object(posture, "gate_read", _read_for_this_host()), account_untouched(asked):
            _drop_posture_env()
            report = doctor.run(None, root=self.home)
        self.assertEqual(asked, [])
        return report

    def test_a_live_run_has_one_row_per_adapter_in_the_report_shape(self):
        import recursion_core.setup.doctor as doctor
        from recursion_core.setup.tests.test_doctor import _plain_report

        report = self._live()
        _plain_report(report)
        rows = [row for row in report["checks"] if row["id"] == posture.CHECK_ID]
        self.assertEqual([row["subject"] for row in rows], list(posture.ADAPTERS))
        self.assertNotIn("fail", {row["state"] for row in rows})
        codex = next(row for row in rows if row["subject"] == "codex")
        self.assertEqual((codex["state"], codex["detail"].split(";")[0]), ("ok", "posture hardened"))
        without = {"generated_at": report["generated_at"],
                   "checks": [row for row in report["checks"] if row["id"] != posture.CHECK_ID]}
        self.assertEqual(doctor.exit_code(report), doctor.exit_code(without))
        self.assertIn("adapter.telemetry (codex): ok  posture hardened", doctor.text(report))

    def test_the_cli_flag_adds_remediation_and_keeps_the_report(self):
        import recursion_core._entrypoints as entry
        import recursion_core.setup.doctor as doctor
        from recursion_core.setup.tests.test_doctor import _plain_report

        report = self._live()
        outputs = {}
        with mock.patch.object(doctor, "run", lambda probes=None: report), \
                mock.patch.object(entry, "_linux", return_value=True):
            for argv in (["doctor", "--json"], ["doctor", "--json", "--show-remediation"],
                         ["doctor"], ["doctor", "--show-remediation"], ["doctor", "--help"]):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = entry.main(argv)
                outputs[tuple(argv)] = (code, out.getvalue(), err.getvalue())
        self.assertIn("--show-remediation", outputs[("doctor", "--help")][1])
        plain = json.loads(outputs[("doctor", "--json")][1])
        shown = json.loads(outputs[("doctor", "--json", "--show-remediation")][1])
        self.assertNotIn("remediation", plain)
        _plain_report(plain)
        remediation = shown.pop("remediation")
        self.assertEqual(shown, plain)
        self.assertIn("changes no adapter config", remediation["note"])
        listed = [entry_["adapter"] for entry_ in remediation["adapters"]]
        self.assertNotIn("codex", listed)  # hardened
        self.assertIn("claude", listed)  # its settings file is there and sets no opt-out
        self.assertNotIn("gemini", listed)  # PATH is empty and it has no settings file: not_detected
        text = outputs[("doctor", "--show-remediation")][1]
        self.assertTrue(text.startswith(outputs[("doctor",)][1]))
        self.assertIn("remediation: Recursion changes no adapter config", text)
        codes = {value[0] for key, value in outputs.items() if key != ("doctor", "--help")}
        self.assertEqual(len(codes), 1)


class RemediationTests(unittest.TestCase):
    def _report(self, *pairs):
        return {"generated_at": "x", "checks": [
            {"id": posture.CHECK_ID, "subject": adapter, "state": "warn", "detail": f"posture {status}; x",
             "fix": None} for adapter, status in pairs]}

    def test_only_detected_adapters_that_are_not_hardened_are_listed(self):
        report = self._report(("codex", "hardened"), ("claude", "default_enabled"), ("gemini", "not_detected"),
                              ("opencode", "partial"), ("codex", "partial"), ("other", "partial"))
        report["checks"].append({"id": "engine.binary", "subject": "gemini", "detail": "posture partial;"})
        report["checks"].append("not a row")
        found = posture.remediation(report)
        self.assertEqual([(item["adapter"], item["status"]) for item in found["adapters"]],
                         [("claude", "default_enabled"), ("opencode", "partial"), ("codex", "partial")])
        self.assertIn("Recursion changes no adapter config", found["note"])

    def test_an_unparseable_adapter_still_gets_its_settings(self):
        found = posture.remediation(self._report(("gemini", "unparseable")))
        self.assertEqual([item["adapter"] for item in found["adapters"]], ["gemini"])
        self.assertIn("usageStatisticsEnabled", found["adapters"][0]["snippet"])

    def test_every_snippet_is_well_formed_and_the_codex_note_names_the_vendor_controls(self):
        import tomllib

        codex = posture._REMEDY["codex"][0]
        self.assertEqual(tomllib.loads(codex)["analytics"]["enabled"], False)
        gemini = posture._REMEDY["gemini"][0].split("# and")[0].split("\n", 1)[1]
        self.assertEqual(json.loads(gemini)["privacy"]["usageStatisticsEnabled"], False)
        claude = posture._REMEDY["claude"][0].split("# or")[0].split("\n", 1)[1]
        self.assertEqual(json.loads("{" + claude + "}")["env"]["DISABLE_TELEMETRY"], "1")
        self.assertIn("web account settings", posture._REMEDY["codex"][1])

    def test_nothing_to_copy_is_one_line_and_bad_reports_give_no_entries(self):
        self.assertEqual(posture.remediation_text(self._report(("codex", "hardened"))).count("\n"), 1)
        for bad in (None, [], {"checks": "x"}, {"checks": [{"id": posture.CHECK_ID, "subject": "codex",
                                                              "detail": 3}]}):
            self.assertEqual(posture.remediation(bad)["adapters"], [])


class GeminiCommentTests(_Home):
    """Gemini CLI reads its settings.json through strip-json-comments; Claude Code's stays strict JSON."""

    _COMMENTED = (
        "// usage statistics and telemetry are both off\n"
        "{\n"
        "  /* the nested layout */\n"
        "  \"privacy\": {\"usageStatisticsEnabled\": false}, // inline\n"
        "  \"telemetry\": /* inline block */ {\"enabled\": false}\n"
        "}\n"
    )

    def gemini(self, data, environ=None):
        self.put(".gemini/settings.json", data)
        return self.inspect(environ)

    def test_line_and_block_comments_are_read_as_gemini_reads_them(self):
        found = self.gemini(self._COMMENTED)
        self.assertEqual(_status(found, "gemini"), "hardened")
        self.assertIn("usageStatisticsEnabled=off", _signals(found, "gemini"))
        self.assertIn("telemetry.enabled=off", _signals(found, "gemini"))
        for data in (_GEMINI_HARDENED + " // the last line has no line end",
                     _GEMINI_HARDENED + " /**/ /***/ /* a * b / c */ /*/ */",
                     '{"privacy": {"usageStatisticsEnabled": false}, "telemetry": {"enabled": false}'
                     ' // , "telemetry": {"enabled": true}\n}',
                     '{/* "privacy": {"usageStatisticsEnabled": true}, */'
                     ' "privacy": {"usageStatisticsEnabled": false}}'):
            with self.subTest(data=data[-40:]):
                self.assertEqual(_status(self.gemini(data), "gemini"), "hardened")

    def test_crlf_and_a_lone_cr_end_a_line_comment(self):
        self.assertEqual(_status(self.gemini(self._COMMENTED.replace("\n", "\r\n")), "gemini"), "hardened")
        self.assertEqual(_status(self.gemini(self._COMMENTED.replace("\n", "\r")), "gemini"), "hardened")
        # The text after the CR is read again: telemetry on with usage statistics off is partial.
        data = '{"privacy": {"usageStatisticsEnabled": false} // x\r, "telemetry": {"enabled": true}}'
        self.assertEqual(_status(self.gemini(data), "gemini"), "partial")
        self.assertEqual(_status(self.gemini(data.replace("\r", "\r\n")), "gemini"), "partial")

    def test_comment_markers_inside_strings_are_kept(self):
        rest = '"privacy": {"usageStatisticsEnabled": false}, "telemetry": {"enabled": false}}'
        for data in ('{"proxy": "http://example.invalid/*x*/", "note": "a // b /* c", ' + rest,
                     '{"note": "say \\"//\\" and \\"/*\\"", ' + rest,
                     '{"note": "\\\\", ' + rest + ' // tail',
                     '{"note": "\\\\\\"// \\\\", ' + rest,
                     '{"// not a comment": "/* nor this */", ' + rest):
            with self.subTest(data=data[:40]):
                self.assertEqual(_status(self.gemini(data), "gemini"), "hardened")
        self.assertEqual(posture._strip_comments('{"a": "//", "b": "/*", "c": "\\"//"}'),
                         '{"a": "//", "b": "/*", "c": "\\"//"}')

    def test_an_unterminated_block_comment_is_unparseable_and_shows_no_byte(self):
        for data in (_GEMINI_HARDENED + " /* tail",
                     '{"privacy": {"usageStatisticsEnabled": false} /* , "telemetry": {"enabled": true}}',
                     _GEMINI_HARDENED + " /* " + _CANARY,
                     _GEMINI_HARDENED + " /*/",
                     '{"note": "/* in a string */"} /'):
            with self.subTest(data=data[-30:]):
                found = self.gemini(data)
                self.assertEqual(_status(found, "gemini"), "unparseable")
                self.assertNotIn(_CANARY, json.dumps(posture.rows(found)))
                row = next(row for row in posture.rows(found) if row["subject"] == "gemini")
                self.assertIn("could not be parsed", row["detail"])
        with self.assertRaises(ValueError):
            posture._strip_comments('{} /* ' + "x" * 1000)

    def test_repeated_keys_stay_refused_across_comments(self):
        for data in ('{"privacy": {"usageStatisticsEnabled": false}, /* c */'
                     ' "privacy": {"usageStatisticsEnabled": true}}',
                     '// c\n{"telemetry": {"enabled": false}, // c\n"telemetry": {"enabled": false}}',
                     '{"privacy": {"usageStatisticsEnabled": false, /* c */ "usageStatisticsEnabled": false}}'):
            with self.subTest(data=data[:40]):
                self.assertEqual(_status(self.gemini(data), "gemini"), "unparseable")

    def test_wrong_types_and_the_size_cap_still_apply(self):
        self.assertEqual(_status(self.gemini('/* c */ {"telemetry": {"enabled": "false"}}'), "gemini"),
                         "unparseable")
        self.assertEqual(_status(self.gemini('// c\n[]'), "gemini"), "unparseable")
        self.put(".gemini/settings.json", "// " + "a" * (posture.MAX_CONFIG_BYTES + 1) + "\n{}")
        reads = _Reads()
        found = posture.inspect(self.home, _Environ(), _which(*posture.ADAPTERS), read=reads)
        self.assertEqual(_status(found, "gemini"), "unparseable")
        self.assertEqual(reads.paths, [])

    def test_claude_settings_stay_strict_json(self):
        strict = '{"env": {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1"}}'
        self.put(".claude/settings.json", strict)
        self.assertEqual(_status(self.inspect(), "claude"), "hardened")
        for data in ("// c\n" + strict, "/* c */ " + strict, strict + " // c", strict + " /* c */",
                     strict.replace("{\"DISABLE", "{/* c */\"DISABLE")):
            with self.subTest(data=data[:20]):
                self.put(".claude/settings.json", data)
                found = self.inspect()
                self.assertEqual(_status(found, "claude"), "unparseable")
                row = next(row for row in posture.rows(found) if row["subject"] == "claude")
                self.assertIn("could not be parsed", row["detail"])

    def test_the_comment_scan_keeps_comment_free_json_and_handles_long_runs(self):
        for text in ("{}", _GEMINI_HARDENED, json.dumps({"a": ["/", "*", "\\", "\""], "b": "x/y*z"}),
                     '{"a": "\\u002f\\u002f"}'):
            self.assertEqual(posture._strip_comments(text), text)
        size = posture.MAX_CONFIG_BYTES
        self.assertEqual(posture._strip_comments("/*" + "/" * size + "*/{}"), " {}")
        self.assertEqual(posture._strip_comments("//" * size + "\n{}"), " \n{}")
        quoted = '"' + '\\"' * size + '"'
        self.assertEqual(posture._strip_comments(quoted), quoted)
        with self.assertRaises(ValueError):
            posture._strip_comments("/*" * size)


if __name__ == "__main__":
    unittest.main()
