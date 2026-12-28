"""Modularization contract tests for ``recursion_core.setup.observe`` (CSL-238).

Verifies the acyclic 3-module split (``_observe_parsers``, ``_observe_io`` -> ``observe``):
- Every split module stays within the ``<= 550`` raw LOC ceiling.
- Acyclic static import DAG with zero circular imports and zero daemon/routes coupling.
- Full top-level attribute parity on ``observe`` (including stdlib and cache attributes).
- Facade monkeypatch targets on ``observe`` propagate into sibling helpers in both
  ``_observe_io`` and ``_observe_parsers``.
"""

from __future__ import annotations

import ast
import errno
import inspect
import json
import os
import pathlib
import subprocess
import sys
import sysconfig
import tempfile
import types
import unittest
from unittest import mock

CORE = pathlib.Path(__file__).resolve().parents[3]
SETUP_DIR = CORE / "recursion_core" / "setup"
SPLIT_MODULES = ("_observe_parsers.py", "_observe_io.py", "observe.py")
MAX_RAW_LOC = 550
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))

BASE_OBSERVE_ATTRS = frozenset({
    "GateRefused",
    "ObserveRefused",
    "_COMMAND_CAP",
    "_LOGIN",
    "_LOGIN_TIMEOUT_S",
    "_MAX_BYTES",
    "_NAME_CAP",
    "_NT_KERNEL32",
    "_NT_PATH_LOCKS",
    "_NT_PATH_LOCKS_GUARD",
    "_NT_SHARE_DEADLINE",
    "_NT_SHARE_FIRST_SLEEP",
    "_NT_SHARE_JITTER",
    "_NT_SHARE_MAX_SLEEP",
    "_NT_SHARE_RETRIES",
    "_NT_SHARE_WINERRORS",
    "_NtPathLock",
    "_PARSERS",
    "_POSIX_GETEUID",
    "_RECORD_CAP",
    "_RECORD_NAME",
    "_absolute_path",
    "_allow_git",
    "_allow_json",
    "_allow_mapping",
    "_allow_toml",
    "_default_runner",
    "_denied_ids",
    "_emit",
    "_ensure_dir",
    "_exit_code",
    "_extra_flag",
    "_first_str",
    "_git_section",
    "_inspect",
    "_inspect_file",
    "_is_link",
    "_login_env",
    "_now",
    "_nt_kernel32",
    "_nt_lock_key",
    "_nt_share_delay",
    "_open_pinned_dir",
    "_open_record_nt",
    "_passwd_home",
    "_path_blocked",
    "_paths",
    "_persist",
    "_program_name",
    "_read_flags",
    "_read_record",
    "_read_record_fd",
    "_real_dir",
    "_refuse_linked_component",
    "_refuse_unless_dir",
    "_require",
    "_require_trusted_chain",
    "_retry_nt_sharing",
    "_servers",
    "_source",
    "_specs",
    "_supports_dir_fd",
    "_text_under",
    "_unlink_regular",
    "_write_bytes",
    "_write_flags",
    "annotations",
    "command",
    "denied_paths",
    "deny_scope",
    "dt",
    "errno",
    "hashlib",
    "inside_root",
    "is_denied",
    "json",
    "os",
    "random",
    "read_regular_file",
    "run",
    "shutil",
    "stat",
    "subprocess",
    "sys",
    "threading",
    "time",
    "tomllib",
    "value_rule",
})


def _fresh_python(code: str) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update({"PYTHONPATH": str(CORE), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})
    flags = ["-S", "-B", *(["-X", "gil=0"] if FREE_THREADED else [])]
    done = subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        cwd=str(CORE),
        env=env,
        timeout=120,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(f"subprocess failed ({done.returncode}):\n{done.stderr}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def _imported_targets(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    targets: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                targets.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            targets.add(node.module)
            for alias in node.names:
                targets.add(f"{node.module}.{alias.name}")
    return targets


class ObserveModularContractTests(unittest.TestCase):
    def test_split_modules_stay_below_loc_ceiling(self) -> None:
        for filename in SPLIT_MODULES:
            path = SETUP_DIR / filename
            self.assertTrue(path.is_file(), f"missing split module {filename}")
            raw_loc = len(path.read_text(encoding="utf-8").splitlines())
            with self.subTest(module=filename, raw_loc=raw_loc):
                self.assertLessEqual(raw_loc, MAX_RAW_LOC)

    def test_acyclic_static_import_dag(self) -> None:
        parsers_imports = _imported_targets(SETUP_DIR / "_observe_parsers.py")
        io_imports = _imported_targets(SETUP_DIR / "_observe_io.py")
        facade_imports = _imported_targets(SETUP_DIR / "observe.py")

        self.assertNotIn("recursion_core.setup.observe", parsers_imports)
        self.assertNotIn("recursion_core.setup._observe_io", parsers_imports)
        self.assertNotIn("recursion_core.setup.observe", io_imports)
        self.assertNotIn("recursion_core.setup._observe_parsers", io_imports)
        self.assertIn("recursion_core.setup._observe_parsers", facade_imports)
        self.assertIn("recursion_core.setup._observe_io", facade_imports)

    def test_fresh_imports_succeed_without_cycles_or_heavy_modules(self) -> None:
        for entry in (
            "recursion_core.setup._observe_parsers",
            "recursion_core.setup._observe_io",
            "recursion_core.setup.observe",
        ):
            with self.subTest(entry=entry):
                got = _fresh_python(
                    "import importlib, json, sys\n"
                    f"mod = importlib.import_module({entry!r})\n"
                    "print(json.dumps({\n"
                    "    'name': mod.__name__,\n"
                    "    'observe_loaded': 'recursion_core.setup.observe' in sys.modules,\n"
                    "    'daemon_loaded': any(m.startswith('recursion_core.daemon') for m in sys.modules),\n"
                    "    'routes_loaded': any(m.startswith('recursion_core.routes') for m in sys.modules),\n"
                    "}))\n"
                )
                self.assertEqual(got["name"], entry)
                self.assertFalse(got["daemon_loaded"])
                self.assertFalse(got["routes_loaded"])
                if entry != "recursion_core.setup.observe":
                    self.assertFalse(got["observe_loaded"])

    def test_full_base_attribute_parity_and_signatures(self) -> None:
        from recursion_core.setup import _observe_io, _observe_parsers, observe

        head_attrs = set(dir(observe))
        missing = sorted(BASE_OBSERVE_ATTRS - head_attrs)
        self.assertEqual(missing, [], f"observe missing base attributes: {missing}")
        self.assertIs(observe._NT_PATH_LOCKS, _observe_io._NT_PATH_LOCKS)
        self.assertIs(observe._NtPathLock, _observe_io._NtPathLock)
        self.assertEqual(list(inspect.signature(observe._NtPathLock.__init__).parameters), ["self", "path"])
        self.assertIs(observe._allow_git, _observe_parsers._allow_git)
        self.assertIs(observe._allow_json, _observe_parsers._allow_json)
        self.assertIs(observe._allow_toml, _observe_parsers._allow_toml)
        self.assertIn("read_regular_file", observe._path_blocked.__doc__ or "")

    def test_facade_monkeypatch_propagation_io(self) -> None:
        from recursion_core.setup import observe

        with mock.patch.object(observe, "_extra_flag", return_value=0) as extra_mock:
            self.assertEqual(observe._write_flags(), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            self.assertEqual(observe._read_flags(), os.O_RDONLY)
            self.assertGreaterEqual(extra_mock.call_count, 8)

        with (
            mock.patch.object(observe, "_NT_SHARE_FIRST_SLEEP", 0.5),
            mock.patch.object(observe, "_NT_SHARE_MAX_SLEEP", 0.25),
            mock.patch.object(observe, "_NT_SHARE_JITTER", 0.0),
        ):
            self.assertAlmostEqual(observe._nt_share_delay(0), 0.25)

        fake_locks: dict[str, list] = {}
        with (
            mock.patch.object(observe.os, "name", "nt"),
            mock.patch.object(observe, "_nt_lock_key", return_value="patched-key") as key_mock,
            mock.patch.object(observe, "_NT_PATH_LOCKS", fake_locks),
        ):
            with observe._NtPathLock("any-path"):
                self.assertIn("patched-key", fake_locks)
            self.assertEqual(fake_locks, {})
            key_mock.assert_called_once_with("any-path")

        with tempfile.TemporaryDirectory(prefix="obs-contract-") as td:
            record_path = os.path.join(td, "record.json")
            with open(record_path, "wb") as handle:
                handle.write(b'{"code":"ok"}\n')
            k32 = mock.Mock()
            k32.GetLastError.return_value = 32
            calls = []
            real_open = os.open

            def flaky_open(target, flags, *args, **kwargs):
                if target == record_path:
                    calls.append(1)
                    if len(calls) == 1:
                        raise PermissionError(errno.EACCES, "denied", record_path)
                return real_open(target, flags, *args, **kwargs)

            with (
                mock.patch.object(observe.os, "name", "nt"),
                mock.patch.object(observe.os, "open", side_effect=flaky_open),
                mock.patch.object(observe.time, "sleep") as sleep,
                mock.patch.object(observe, "_NT_KERNEL32", k32),
            ):
                self.assertEqual(observe._read_record(record_path, dir_fd=None), '{"code":"ok"}\n')
            self.assertEqual(len(calls), 2)
            self.assertEqual(sleep.call_count, 1)

            sentinel = mock.MagicMock()
            with (
                mock.patch.object(observe, "_NtPathLock", return_value=sentinel) as lock_cls,
                mock.patch.object(observe, "_read_record_fd", return_value="patched-body\n") as rfd,
            ):
                got = observe._read_record(record_path, dir_fd=None)
                self.assertEqual(got, "patched-body\n")
                lock_cls.assert_called_once_with(record_path)
                rfd.assert_called_once()
                os.close(rfd.call_args.args[0])

    def test_facade_monkeypatch_propagation_parsers(self) -> None:
        from recursion_core.setup import observe

        with mock.patch.object(observe, "_allow_mapping", return_value={"patched": True}) as am:
            self.assertEqual(observe._allow_json(b'{"model":"x"}'), {"patched": True})
            self.assertEqual(observe._allow_toml(b'model = "x"\n'), {"patched": True})
            self.assertEqual(am.call_count, 2)

        with (
            mock.patch.object(observe, "_LOGIN", {"custom": ["custom", "check"]}),
            mock.patch.object(observe, "_exit_code", return_value=7) as ec,
        ):
            row = observe._source("custom", [], lambda argv: 0)
            self.assertEqual(row["login_exit_code"], 7)
            ec.assert_called_once()

        with mock.patch.object(observe, "_NAME_CAP", 3):
            self.assertEqual(observe._servers({"toolong": {"command": "echo"}}), [])

        fake_subproc = types.SimpleNamespace(
            DEVNULL=subprocess.DEVNULL,
            TimeoutExpired=subprocess.TimeoutExpired,
            run=mock.Mock(return_value=types.SimpleNamespace(returncode=42)),
        )
        fake_shutil = types.SimpleNamespace(which=mock.Mock(return_value=os.path.abspath("claude-bin")))
        with (
            mock.patch.object(observe, "subprocess", fake_subproc),
            mock.patch.object(observe, "shutil", fake_shutil),
            mock.patch.object(observe, "_absolute_path", return_value=os.path.abspath("bin")),
            mock.patch.object(observe, "_login_env", return_value={"PATH": os.path.abspath("bin")}),
        ):
            self.assertEqual(observe._default_runner(["claude", "auth", "status"]), 42)
            fake_subproc.run.assert_called_once()

        fake_os = types.SimpleNamespace(path=types.SimpleNamespace(join=lambda *p: "|".join(p)))
        with mock.patch.object(observe, "os", fake_os):
            specs = dict(observe._specs("H", "P"))
            self.assertEqual(specs["codex"][0][0], "H|.codex|config.toml")


if __name__ == "__main__":
    unittest.main()
