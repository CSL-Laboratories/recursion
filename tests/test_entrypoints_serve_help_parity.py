"""Cross-OS parity tests for ``recursiond serve`` help, usage errors, and runtime checks."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_ROOT = REPO_ROOT / "core"
if str(CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(CORE_ROOT))

from recursion_core import _entrypoints as entry  # noqa: E402


def _run_main(argv: list[str], *, prog: str = "recursiond") -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch.object(sys, "argv", [prog, *argv]),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
    ):
        code = entry.main(argv)
    return code, out.getvalue(), err.getvalue()


@contextlib.contextmanager
def _sim_runtime(platform: str, *, py_version: tuple[int, int] = (3, 12), gil_disabled: int = 0):
    fake_ver = (py_version[0], py_version[1], 0, "final", 0)
    fake_impl = types.SimpleNamespace(
        name="cpython",
        cache_tag=getattr(sys.implementation, "cache_tag", f"cpython-{py_version[0]}{py_version[1]}"),
    )
    with (
        mock.patch.object(entry.sys, "platform", platform),
        mock.patch.object(entry.sys, "version_info", fake_ver),
        mock.patch.object(entry.sys, "implementation", fake_impl),
        mock.patch.object(entry.sysconfig, "get_config_var", return_value=gil_disabled),
    ):
        yield


_PROFILES = (
    ("linux-3.12-gil", "linux", (3, 12), 0),
    ("linux-3.14t-nogil", "linux", (3, 14), 1),
    ("darwin-3.13", "darwin", (3, 13), 0),
    ("win32-3.13", "win32", (3, 13), 0),
)


class ServeHelpCrossOSParityTests(unittest.TestCase):
    def test_standalone_serve_help_exits_zero_identically_across_all_platforms(self) -> None:
        outputs: dict[str, list[str]] = {"--help": [], "-h": []}
        for label, platform, py_ver, gil_disabled in _PROFILES:
            for flag in ("--help", "-h"):
                with self.subTest(profile=label, flag=flag):
                    with (
                        _sim_runtime(platform, py_version=py_ver, gil_disabled=gil_disabled),
                        mock.patch("os.execv", side_effect=AssertionError("execv must not run for help")),
                        mock.patch.object(entry, "_local_serve", side_effect=AssertionError("local_serve must not run")),
                    ):
                        code, out, err = _run_main(["serve", flag])
                    self.assertEqual((code, err), (0, ""))
                    self.assertTrue(out.startswith("usage: recursiond serve [options]\n"), out)
                    self.assertIn("--gui-port", out)
                    self.assertIn("--sweep-seconds", out)
                    self.assertIn("--plugin", out)
                    self.assertIn("--routes", out)
                    self.assertIn("--config-dir", out)
                    self.assertIn("--state-dir", out)
                    outputs[flag].append(out)
        for flag, rendered in outputs.items():
            self.assertEqual(len(set(rendered)), 1, f"help output diverged across platforms for {flag}")

    def test_serve_help_preserves_recursion_launcher_alias_across_platforms(self) -> None:
        for label, platform, py_ver, gil_disabled in _PROFILES:
            with self.subTest(profile=label):
                with (
                    _sim_runtime(platform, py_version=py_ver, gil_disabled=gil_disabled),
                    mock.patch("os.execv", side_effect=AssertionError("execv must not run")),
                    mock.patch.object(entry, "_local_serve", side_effect=AssertionError("local_serve must not run")),
                ):
                    code, out, err = _run_main(["serve", "--help"], prog="recursion.exe")
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.startswith("usage: recursion serve [options]\n"), out)

    def test_mixed_help_and_invalid_flags_exit_two_across_all_platforms(self) -> None:
        bad_cases = (
            ["serve", "--help", "x"],
            ["serve", "-h", "x"],
            ["serve", "x", "--help"],
            ["serve", "--help", "--help"],
            ["serve", "--gui-port", "8765", "--help"],
            ["serve", "-hx"],
            ["serve", "--hel"],
            ["serve", "--help=1"],
            ["serve", "--bogus-flag"],
            ["serve", "--gui-port", "notanint"],
            ["serve", "--gui-port", "70000"],
            ["serve", "--gui-port", "-1"],
            ["serve", "extra-positional"],
        )
        for label, platform, py_ver, gil_disabled in _PROFILES:
            for argv in bad_cases:
                with self.subTest(profile=label, argv=argv):
                    with (
                        _sim_runtime(platform, py_version=py_ver, gil_disabled=gil_disabled),
                        mock.patch("os.execv", side_effect=AssertionError("execv must not run on usage error")),
                    ):
                        code, out, err = _run_main(argv)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("usage error:", err)

    def test_linux_sweep_seconds_bounds_checked_before_runtime_refusal(self) -> None:
        for bad_val in ("0", "-1", "nan", "inf", "notanumber"):
            for py_ver, gil_disabled in (((3, 12), 0), ((3, 14), 1)):
                with self.subTest(sweep=bad_val, py_ver=py_ver):
                    with (
                        _sim_runtime("linux", py_version=py_ver, gil_disabled=gil_disabled),
                        mock.patch("os.execv", side_effect=AssertionError("execv must not run")),
                    ):
                        code, out, err = _run_main(["serve", "--sweep-seconds", bad_val])
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("usage error:", err)

    def test_actual_serve_runtime_refusal_and_forwarding_preserved(self) -> None:
        # Linux non-3.14t still refuses valid serve invocations with build_not_free_threaded (exit 1).
        for argv in (["serve"], ["serve", "--gui-port", "8765"], ["serve", "--plugin", "relative/dir"]):
            with self.subTest(linux_refuse=argv):
                with (
                    _sim_runtime("linux", py_version=(3, 12), gil_disabled=0),
                    mock.patch("os.execv", side_effect=AssertionError("execv must not run on non-3.14t")),
                ):
                    code, out, err = _run_main(argv)
                self.assertEqual((code, err), (1, ""))
                answer = json.loads(out)
                self.assertEqual(answer["code"], "build_not_free_threaded")
                self.assertIn("python3.14t", answer["detail"])

        # Linux 3.14t still forwards valid daemon options (including unambiguous abbreviations
        # accepted by daemon.__main__.cli() and iterator inputs) verbatim to os.execv.
        for as_iter, expected in (
            (True, ["--gui-port", "9000", "--sweep-seconds", "2.5", "--plugin", "/opt/p"]),
            (False, ["--g", "1", "--sweep", "1", "--pl", "/p"]),
            (False, ["--gui-p=0"]),
        ):
            arg_input = iter(expected) if as_iter else expected
            with self.subTest(forwarded=expected):
                with (
                    _sim_runtime("linux", py_version=(3, 14), gil_disabled=1),
                    mock.patch("os.execv") as execv,
                ):
                    entry.serve(arg_input)
                execv.assert_called_once_with(
                    sys.executable,
                    [sys.executable, "-X", "gil=0", "-m", "recursion_core.daemon", *expected],
                )

        # Linux non-3.14t also accepts abbreviated daemon flags before refusing on build type,
        # while still rejecting out-of-range abbreviated values with exit 2.
        with (
            _sim_runtime("linux", py_version=(3, 12), gil_disabled=0),
            mock.patch("os.execv", side_effect=AssertionError("execv must not run")),
        ):
            code_ok_syntax, out_refuse, err_refuse = _run_main(["serve", "--g", "1", "--pl", "/p"])
            code_bad_port, out_bad, err_bad = _run_main(["serve", "--g", "70000"])
        self.assertEqual((code_ok_syntax, err_refuse, json.loads(out_refuse)["code"]), (1, "", "build_not_free_threaded"))
        self.assertEqual((code_bad_port, out_bad), (2, ""))
        self.assertIn("usage error:", err_bad)

        # macOS and Windows still dispatch valid serve flags to _local_serve.
        for platform in ("darwin", "win32"):
            with self.subTest(local_dispatch=platform):
                with (
                    _sim_runtime(platform, py_version=(3, 13), gil_disabled=0),
                    mock.patch("os.execv", side_effect=AssertionError("execv must not run off Linux")),
                    mock.patch.object(entry, "_local_serve", return_value=0) as local_serve,
                ):
                    code, out, err = _run_main(["serve", "--once", "--gui-port", "0"])
                self.assertEqual((code, out, err), (0, "", ""))
                local_serve.assert_called_once_with(["--once", "--gui-port", "0"], prog="recursiond serve")

    def test_pure_ascii_lf_hygiene_of_entrypoints_and_this_test(self) -> None:
        rels = ("core/recursion_core/_entrypoints.py", "tests/test_entrypoints_serve_help_parity.py")
        git_env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
        for rel in rels:
            path = REPO_ROOT / rel
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), rel)
            self.assertTrue(all(b < 128 for b in raw), rel)
            # Windows checkouts with core.autocrlf=true may write CRLF in the working tree;
            # still reject bare CR bytes and verify committed git blobs stay LF-only.
            checked = raw.replace(b"\r\n", b"\n") if os.name == "nt" else raw
            self.assertNotIn(b"\r", checked, rel)
            if (REPO_ROOT / ".git").exists():
                try:
                    proc = subprocess.run(
                        ["git", "-C", str(REPO_ROOT), "-c", "safe.directory=*", "show", f"HEAD:{rel}"],
                        capture_output=True, env=git_env, timeout=15,
                    )
                except OSError:
                    proc = None
                if proc is not None and proc.returncode == 0:
                    blob = proc.stdout
                    self.assertFalse(blob.startswith(b"\xef\xbb\xbf"), f"HEAD:{rel}")
                    self.assertNotIn(b"\r", blob, f"HEAD:{rel}")
                    self.assertTrue(all(b < 128 for b in blob), f"HEAD:{rel}")


if __name__ == "__main__":
    unittest.main()
