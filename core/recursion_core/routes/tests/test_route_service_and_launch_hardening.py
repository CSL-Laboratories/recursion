"""Regression tests for RouteService error translation and Windows child_env."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.routes import contract as c
from recursion_core.routes import launch
from recursion_core.routes.service import RouteService


def _sample_request(request_id: str = "req-1") -> dict:
    return {
        "contract": "recursion.route/v0",
        "request_id": request_id,
        "tenant": "tenant-a",
        "route": {
            "engine": "codex",
            "model": "gpt-5",
            "connection": {"kind": "subscription", "id": "demo"},
        },
        "deadline_s": 10,
        "prompt": "ping",
    }


class RouteServiceAdapterFailureTests(unittest.TestCase):
    def _make_service(self, adapter: object) -> tuple[RouteService, Mock]:
        breaker = Mock()
        breaker.admit.return_value = {"admitted": True, "probe": False}
        breaker.record.return_value = "recorded"
        return RouteService({"codex": adapter}, breaker, lambda: 0.0), breaker

    def test_handle_translates_adapter_exception_to_engine_error(self) -> None:
        def boom(*_args):
            raise OSError("network unreachable")

        svc, breaker = self._make_service(SimpleNamespace(run=boom))
        res = svc.handle(_sample_request("r-handle"))
        self.assertEqual(res["request_id"], "r-handle")
        self.assertEqual(res["code"], c.ENGINE_ERROR)
        self.assertEqual(res["detail"], "adapter_failed")
        self.assertEqual(res["breaker_effect"], "recorded")
        self.assertEqual(breaker.record.call_count, 1)
        self.assertEqual(breaker.record.call_args.args[3]["code"], c.ENGINE_ERROR)

    def test_prepare_in_process_translates_prepare_exec_and_abort_exceptions(self) -> None:
        def boom(*_args):
            raise OSError("adapter down")

        adapter = SimpleNamespace(run=boom, prepare_run=boom)
        svc, breaker = self._make_service(adapter)

        imm, finish = svc.prepare_in_process(_sample_request("r-prep"))
        self.assertIsNone(finish)
        self.assertIsNotNone(imm)
        self.assertEqual(imm["code"], c.ENGINE_ERROR)
        self.assertEqual(imm["detail"], "prepare_failed")
        self.assertEqual(imm["breaker_effect"], "recorded")

        adapter.prepare_run = lambda *_args: (None, boom, boom)
        imm_exec, finish_exec = svc.prepare_in_process(_sample_request("r-exec"))
        self.assertIsNone(imm_exec)
        self.assertIsNotNone(finish_exec)
        res_exec = finish_exec(abort=False)
        self.assertEqual(res_exec["code"], c.ENGINE_ERROR)
        self.assertEqual(res_exec["detail"], "adapter_failed")
        self.assertEqual(res_exec["breaker_effect"], "recorded")

        imm_abort, finish_abort = svc.prepare_in_process(_sample_request("r-abort"))
        self.assertIsNone(imm_abort)
        self.assertIsNotNone(finish_abort)
        res_abort = finish_abort(abort=True)
        self.assertEqual(res_abort["code"], c.ENGINE_ERROR)
        self.assertEqual(res_abort["detail"], "worker_start_failed")
        self.assertEqual(res_abort["breaker_effect"], "recorded")

        self.assertEqual(breaker.record.call_count, 3)
        self.assertEqual(
            [call.args[3]["code"] for call in breaker.record.call_args_list],
            [c.ENGINE_ERROR, c.ENGINE_ERROR, c.ENGINE_ERROR],
        )

    def test_base_exception_propagates_after_recording_probe_release(self) -> None:
        def interrupt(*_args):
            raise KeyboardInterrupt("stop")

        adapter = SimpleNamespace(run=interrupt, prepare_run=interrupt)
        svc, breaker = self._make_service(adapter)
        with self.assertRaises(KeyboardInterrupt):
            svc.handle(_sample_request("r-ki-handle"))
        with self.assertRaises(KeyboardInterrupt):
            svc.prepare_in_process(_sample_request("r-ki-prep"))

        adapter.prepare_run = lambda *_args: (None, interrupt, interrupt)
        _, finish_exec = svc.prepare_in_process(_sample_request("r-ki-exec"))
        with self.assertRaises(KeyboardInterrupt):
            finish_exec(abort=False)
        _, finish_abort = svc.prepare_in_process(_sample_request("r-ki-abort"))
        with self.assertRaises(KeyboardInterrupt):
            finish_abort(abort=True)

        self.assertEqual(breaker.record.call_count, 4)


class WindowsChildEnvTests(unittest.TestCase):
    def test_win32_child_env_preserves_mixed_case_path_and_extra_names(self) -> None:
        parent = {
            "Path": r"C:\Windows\System32",
            "systemroot": r"C:\Windows",
            "Temp": r"C:\Temp",
            "Custom_Var": "keep-me",
            "SECRET_TOKEN": "drop-me",
        }
        with patch.object(launch.sys, "platform", "win32"):
            env = launch.child_env(parent, extra_names=("CUSTOM_VAR",))
        self.assertEqual(env.get("Path"), r"C:\Windows\System32")
        self.assertEqual(env.get("systemroot"), r"C:\Windows")
        self.assertEqual(env.get("Temp"), r"C:\Temp")
        self.assertEqual(env.get("Custom_Var"), "keep-me")
        self.assertNotIn("SECRET_TOKEN", env)

    def test_win32_child_env_case_insensitive_never_credential_and_dedup(self) -> None:
        parent = {
            "path": "lower-bin",
            "PATH": "upper-bin",
            "api_key": "stale",
            "SystemRoot": r"C:\Windows",
        }
        with patch.object(launch.sys, "platform", "win32"):
            env = launch.child_env(
                parent,
                extra_names=("API_KEY",),
                credential=("API_KEY", "fresh"),
            )
            env_blocked = launch.child_env(parent, never=("Path",))
        path_keys = [k for k in env if k.lower() == "path"]
        self.assertEqual(path_keys, ["PATH"])
        self.assertEqual(env["PATH"], "upper-bin")
        api_keys = [k for k in env if k.lower() == "api_key"]
        self.assertEqual(api_keys, ["API_KEY"])
        self.assertEqual(env["API_KEY"], "fresh")
        self.assertFalse(any(k.lower() == "path" for k in env_blocked))


if __name__ == "__main__":
    unittest.main()
