"""Ordering, wire bytes and resource ownership on the in-process launch paths."""

import builtins
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _in_process_launcher as launch
from recursion_core.daemon._run_context import RunContext, bound_run
from recursion_core.routes import contract


class LaunchTests(unittest.TestCase):
    def test_options_then_argv_then_entire_env_then_policy_then_context(self):
        launcher = launch.InProcessLoopLauncher()
        self.addCleanup(launcher.close)
        ctx = RunContext("bad/id")
        ctx.cancelled = True
        denied = {"FIRST_TOKEN": "1", "SECOND_SECRET": "2"}
        cases = [
            (dict(shell=0, argv=1), "launch_option_denied"),
            (dict(cwd=".", argv=1), "launch_option_denied"),
            (dict(argv=("loop",), env=denied), "argv_malformed"),
            (dict(argv=["loop", "\0"], env=[]), "argv_malformed"),
            (dict(env=[("a", "b")]), "env_malformed"),
            (dict(env={**denied, 3: "v"}), "env_malformed"),
            (dict(env={**denied, "b": "a\0b"}), "env_malformed"),
            (dict(env=denied), "in_process_env_denied:FIRST_TOKEN"),
            (dict(env={"OK": "v"}), "start_abandoned"),
        ]
        with bound_run(ctx):
            for kwargs, detail in cases:
                with self.subTest(detail=detail, kwargs=kwargs):
                    with self.assertRaises(contract.RouteError) as caught:
                        launcher(**kwargs)
                    self.assertEqual((caught.exception.code, caught.exception.detail), (contract.LAUNCH_REFUSED, detail))
        self.assertEqual((ctx.launches, launcher.active_run_ids()), (0, ()))

    def test_policy_import_does_not_scale_with_the_number_of_names(self):
        launcher = launch.InProcessLoopLauncher()
        self.addCleanup(launcher.close)
        original = builtins.__import__
        imports = []

        def record(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "recursion_core.child_env" and fromlist and "policy" in fromlist:
                imports.append(name)
            return original(name, globals, locals, fromlist, level)

        env = {f"SETTING_{i}": str(i) for i in range(128)}
        env["LAST_API_KEY"] = "blocked"
        with mock.patch.object(builtins, "__import__", record), self.assertRaises(contract.RouteError) as caught:
            launcher(["loop"], env=env)
        self.assertEqual(caught.exception.detail, "in_process_env_denied:LAST_API_KEY")
        self.assertLessEqual(len(imports), 1)

    def test_lookup_drains_other_released_runs_in_launch_order(self):
        rows = []
        registry = SimpleNamespace(add=lambda *_: None, state=lambda *args: rows.append(args))
        launcher = launch.InProcessLoopLauncher(daemon=SimpleNamespace(registry=registry))
        self.addCleanup(launcher.close)
        handles = [launcher(run_id=rid) for rid in ("b", "live", "a")]
        for handle in handles:
            handle.enter_loop()
        handles[0].mark_completed()
        rows.clear()
        for handle in (handles[2], handles[0]):
            launcher.release(handle.run_id)
            handle.exit_loop()
        self.assertEqual(rows, [])
        self.assertIs(launcher.get_active_handle("live"), handles[1])
        self.assertEqual(rows, [("b", "terminated", "in_process_ended"), ("a", "terminated", "in_process_stopped")])
        self.assertEqual(launcher.active_run_ids(), ("live",))
        handles[1].exit_loop()
        launcher.release("live")

    def test_registry_callback_can_release_a_later_run_during_the_same_sweep(self):
        def record(rid, state, detail):
            if (rid, state) == ("first", "terminated"):
                launcher.release("second")
                second.exit_loop()

        registry = SimpleNamespace(add=lambda *_: None, state=record)
        launcher = launch.InProcessLoopLauncher(daemon=SimpleNamespace(registry=registry))
        self.addCleanup(launcher.close)
        first = launcher(run_id="first")
        second = launcher(run_id="second")
        first.enter_loop()
        second.enter_loop()
        launcher.release("first")
        first.exit_loop()
        self.assertEqual(launcher.active_run_ids(), ())
        self.assertTrue(second.closed)

    def test_uncached_parent_handle_closed_when_relative_create_raises(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        launcher = launch.InProcessLoopLauncher(state_dir=root)
        self.addCleanup(launcher.close)
        kernel = mock.Mock()
        kernel.CreateFileW.return_value = 19
        api = SimpleNamespace(_kernel32=kernel, FILE_SHARE_ALL=7, _INVALID=-1, FILE_CREATE=2,
                              FILE_DIRECTORY_FILE=1, FILE_OPEN_REPARSE_POINT=0x200000,
                              _nt_open=mock.Mock(side_effect=KeyboardInterrupt))
        with mock.patch.object(launch, "_win32_api", return_value=api):
            self.assertIsNone(launcher._win32_make_run_dir("../bad"))
            kernel.CreateFileW.assert_not_called()
            self.assertRaises(KeyboardInterrupt, launcher._win32_make_run_dir, "valid")
        api._nt_open.assert_called_once_with(19, "valid", 0x00100002, 2, 0x200001)
        kernel.CloseHandle.assert_called_once_with(19)


class OutputTests(unittest.TestCase):
    def test_short_writes_and_exact_byte_cap_after_json_escaping(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        expected = (b'{"method":"item/agentMessage/delta","params":{"itemId":"direct-main",'
                    b'"delta":"\\"\\\\\\n\\u0000\\ud800\xc3\xa9"}}\n')
        writer = launch._BoundedOutputWriter(root, max_bytes=len(expected))
        self.addCleanup(writer.close)
        write = os.write
        with mock.patch.object(os, "write", lambda fd, buf: write(fd, buf[:7])):
            self.assertTrue(writer.write_delta('"\\\n\0\ud800\u00e9'))
        self.assertFalse(writer.capped)
        self.assertFalse(writer.write_delta("extra"))
        self.assertTrue(writer.capped)
        self.assertEqual((root / "stdout.jsonl").read_bytes(), expected)

    def test_custom_id_and_replaced_encoder_reach_deferred_queue(self):
        writer = launch._BoundedOutputWriter(defer_disk_stdout=True)
        self.addCleanup(writer.close)
        self.assertTrue(writer.write_delta("one", item_id='a"\n'))
        with mock.patch.object(launch.json, "dumps", return_value='{"replaced":true}') as encode:
            self.assertTrue(writer.write_delta("two"))
        encode.assert_called_once_with({"method": "item/agentMessage/delta",
                                        "params": {"itemId": "direct-main", "delta": "two"}},
                                       separators=(",", ":"), ensure_ascii=False)
        lines = writer._deferred_buf.take_pending().splitlines()
        self.assertEqual([json.loads(line) for line in lines], [
            {"method": "item/agentMessage/delta", "params": {"itemId": 'a"\n', "delta": "one"}},
            {"replaced": True},
        ])

    def test_interrupted_tmp_delete_still_closes_directory_then_releases_debt_once(self):
        calls = []
        writer = launch._BoundedOutputWriter(run_id="run", pre_minted=("unused", 20, 30),
                                             keep_dir_handle=True, on_release_debt=calls.append)
        handle = launch.InProcessHandle("run", "recursion_loop", output_writer=writer)

        def interrupt(tmp):
            calls.append(tmp)
            raise KeyboardInterrupt

        with (mock.patch.object(launch, "_win32_delete_and_close", interrupt),
              mock.patch.object(launch, "_win32_close_handle", calls.append)):
            self.assertRaises(KeyboardInterrupt, handle.close)
            self.assertTrue(handle.closed)
            self.assertTrue(handle.stopped)
            handle.close()
        self.assertEqual(calls, [30, 20, "run"])

    def test_queued_prep_uses_current_hooks_and_hands_off_handles_once(self):
        queued = []
        writer = launch._BoundedOutputWriter(state_dir="state", run_id="run", keep_dir_handle=True,
                                             dir_creator=lambda rid: (Path(rid), True, 31))
        with (mock.patch.object(launch, "is_native_win32", return_value=True),
              mock.patch.object(launch, "_submit_dir_prep", queued.append)):
            writer.start_async_dir_prep()
            writer.start_async_dir_prep()
        self.assertEqual(len(queued), 1)
        with (mock.patch.object(launch, "_win32_open_stdout_fd", return_value=None) as stdout,
              mock.patch.object(launch, "_win32_create_result_tmp", return_value=32) as create):
            queued.pop()()
        stdout.assert_called_once_with(31)
        create.assert_called_once_with(31)
        self.assertEqual(writer.take_result_handles(), (31, 32))
        self.assertEqual(writer.take_result_handles(), (None, None))
        writer.close()
