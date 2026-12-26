"""Standalone reproducer for B-06: preexec_seam.scrub_env must block extended loader and runtime env vars."""

from __future__ import annotations

import unittest

from recursion_core.hostos import preexec_seam as seam


class B06PreexecEnvHardeningReproTests(unittest.TestCase):
    EXTENDED_DANGEROUS_KEYS = (
        "LD_AUDIT",
        "ld_audit",
        "LD_ORIGIN_PATH",
        "LD_DYNAMIC_WEAK",
        "LD_PROFILE",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_ROOT_PATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONBREAKPOINT",
        "PYTHONEXECUTABLE",
        "GCONV_PATH",
        "gconv_path",
        "GLIBC_TUNABLES",
        "BASH_ENV",
        "ENV",
        "IFS",
        "NODE_OPTIONS",
        "PERL5OPT",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "IBM_JAVA_OPTIONS", "NODE_PATH",
        "PERL5DB", "PERLLIB", "PERL5LIB", "RUBYLIB", "RUBY_ENGINE",
        "BASH_FUNC_ls%%", "SHELLOPTS", "BASHOPTS", "PS4",
        "DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER_PATH", "COR_ENABLE_PROFILING",
        "LUA_INIT", "LUA_PATH", "LUA_CPATH", "LUA_INIT_5_4", "LUA_PATH_5_4", "LUA_CPATH_5_4",
        "PHPRC", "PHP_INI_SCAN_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0",
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "LESSOPEN", "LESSCLOSE",
        "PYTHONWARNINGS", "PYTHONMALLOC", "PYTHONDEVMODE", "PYTHONFAULTHANDLER",
    )

    def test_extended_dangerous_env_keys_are_scrubbed(self) -> None:
        raw = {key: "tainted" for key in self.EXTENDED_DANGEROUS_KEYS}
        raw.update({"Path": "safe", "TZ": "UTC", "PYTHON_DISABLE_REMOTE_DEBUG": "0"})
        clean = seam.scrub_env(raw)
        self.assertEqual(clean, {"PYTHON_DISABLE_REMOTE_DEBUG": "1", "Path": "safe", "TZ": "UTC"})

    def test_inject_forbidden_check_rejects_extended_dangerous_keys(self) -> None:
        for key in (*self.EXTENDED_DANGEROUS_KEYS, "BASH_FUNC_x%%"):
            with self.subTest(key=key):
                with self.assertRaises(seam.PreExecError) as caught:
                    seam.scrub_env({"TZ": "UTC"}, inject_forbidden_check={key: "1"})
                self.assertEqual(caught.exception.code, "E_PREEXEC_ENV_TAINT")

    def test_safe_python_flags_keep_original_values_and_case(self) -> None:
        flags = {
            "PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1", "PYTHONIOENCODING": "utf-8",
            "PYTHONUTF8": "1", "PYTHON_GIL": "0", "PYTHONUNBUFFERED": "1",
        }
        for raw in (flags, {k.lower(): v for k, v in flags.items()}):
            self.assertEqual(seam.scrub_env(raw), {**raw, "PYTHON_DISABLE_REMOTE_DEBUG": "1"})

    def test_invalid_mapping_or_key_is_typed_taint(self) -> None:
        for bad in ([], [("TZ", "UTC")], 1, {1: "x"}, {None: "x"}, {b"PATH": "x"}, {"LD_\0": "x"}):
            for raw, injected in ((bad, None), ({}, bad)):
                with self.subTest(raw=raw, injected=injected), self.assertRaises(seam.PreExecError) as caught:
                    seam.scrub_env(raw, inject_forbidden_check=injected)
                self.assertEqual(caught.exception.code, "E_PREEXEC_ENV_TAINT")

    def test_legacy_forbidden_env_keys_constant_preserved(self) -> None:
        self.assertEqual(
            seam.FORBIDDEN_ENV_KEYS,
            frozenset({
                "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
                "PYTHONSTARTUP", "PYTHONPATH", "PYTHONINSPECT",
            }),
        )


if __name__ == "__main__":
    unittest.main()
