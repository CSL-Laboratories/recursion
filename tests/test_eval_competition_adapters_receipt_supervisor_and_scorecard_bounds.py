"""Bounds of the competition adapters, the task protocol, confined I/O and the scorecard's plan and bundle.

Self-contained and deterministic: standard library only, no network, no child process, no skipped test. The
classes named ``...Contract`` pin behaviour that already held; every other test names a defect it closes.
"""
from __future__ import annotations

import contextlib
import copy
import dataclasses
import functools
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from eval.competition import safeio, supervisor, task_protocol
from eval.competition.adapters import ReferencePolicy, all_adapters
from eval.competition.adapters.osworld import STATE_FILE, OsWorldFixture
from eval.competition.adapters.swe_bench import SweBenchFixture
from eval.competition.adapters.terminal_bench import TerminalBenchFixture
from eval.competition.adapters.ui_e2e import (
    RECEIPT_FILE, UiE2eFixture, fixture_receipt, project_ui_e2e_receipt, recompute,
)
from eval.competition.receipt import canonical_json, merkle_root
from eval.competition.task_protocol import (
    VERDICT_FILE, Action, Observation, SimClock, Snapshot, TaskSpec, recipe_digest,
)
from eval.scorecard import bundle, register, verify_bundle

KEY = b"bounds-test-key"
KEY_ID = "bounds"
DEEP = "[" * 100000
SPEC = dict(id="t", suite="osworld", version="1", recipe_digest="0" * 64, instruction="i", time_ms=1, turns=1,
            grader_kind="desktop_state")


class Text(str):
    """A str subclass: equal to its content, but not a plain str."""


class Number(int):
    """An int subclass."""


class Rows(list):
    """A list subclass."""


class Mapping(dict):
    """A dict subclass."""


@functools.lru_cache(maxsize=1)
def _scorecard_text() -> str:
    adapters = all_adapters()
    rows = []
    for arm, permille in (("baseline", 500), ("candidate", 200)):
        policy = ReferencePolicy(adapters, fail_permille=permille, name=arm)
        rows += supervisor.run_suite(adapters, policy, arm=arm, k=2)
    tasks = [task for adapter in adapters for task in adapter.tasks()]
    plan = register.make_plan("bounds-plan", ["baseline", "candidate"], tasks, 2, resamples=20)
    return json.dumps([register.sign(plan, KEY, KEY_ID), rows])


def scorecard() -> tuple:
    """A fresh signed plan and its receipts."""
    plan, rows = json.loads(_scorecard_text())
    return plan, rows


@functools.lru_cache(maxsize=1)
def archive() -> bytes:
    return bundle.build_bundle(*scorecard(), KEY, KEY_ID)


def verify(data, key=KEY, key_id=KEY_ID) -> dict:
    return verify_bundle.verify(data, key, key_id)


class FolderTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def folder(self, name: str) -> Path:
        path = self.root / name
        path.mkdir()
        return path

    def environment(self, adapter, task_id: str, name: str = "work"):
        env = adapter.new_environment(adapter.task(task_id), repair_tools=False)
        env.setup(self.folder(name), SimClock())
        self.addCleanup(env.teardown)
        return env


class ConfinedIoTests(FolderTest):
    def test_name_that_changes_after_the_check_cannot_leave_the_root(self):
        inside = self.folder("inside")
        (self.root / "secret").write_bytes(b"outside")

        class Shifting(str):
            calls = 0

            def split(self, *args, **kwargs):
                type(self).calls += 1
                return ["name"] if type(self).calls == 1 else ["..", "secret"]

        for write in (False, True):
            Shifting.calls = 0
            with self.subTest(write=write), self.assertRaisesRegex(ValueError, "unsafe_path"):
                with safeio.confined(inside, Shifting("name"), write=write):
                    pass
        self.assertEqual((self.root / "secret").read_bytes(), b"outside")

    def test_directory_handle_asks_for_access_so_its_share_mode_applies(self):
        # CreateFileW ignores the share mode of a handle opened with no access: the folder could be replaced.
        held = self.folder("held")
        create, release = mock.Mock(return_value=7), mock.Mock()
        with mock.patch.dict(sys.modules, {"msvcrt": mock.Mock()}), \
                mock.patch.object(safeio, "_windows_api", return_value=(create, release)):
            with safeio._windows_handle(held, directory=True):
                release.assert_not_called()
        _path, access, share, *_rest = create.call_args.args
        self.assertEqual(access, 1)
        self.assertEqual(share & 4, 0)
        release.assert_called_once_with(7)

    def test_held_folder_swap_never_exposes_the_replacement(self):
        # Windows refuses the swap; POSIX lets it happen and stays on the folder it opened.
        box, other = self.folder("box"), self.folder("other")
        (box / "leaf").write_bytes(b"inside")
        (other / "leaf").write_bytes(b"outside")
        moved = []

        def swap():
            os.rename(box, self.root / "aside")
            os.rename(other, box)
            moved.append(True)

        if os.name == "nt":
            with safeio._windows_handle(box, directory=True), self.assertRaises(PermissionError):
                swap()
            self.assertEqual(moved, [])
        else:
            real = os.open

            def racing(path, flags, *args, **kwargs):
                if path == "leaf":
                    swap()
                return real(path, flags, *args, **kwargs)

            with mock.patch.object(os, "open", racing), safeio.confined(self.root, "box/leaf") as stream:
                self.assertEqual(stream.read(), b"inside")
            self.assertEqual(moved, [True])


class ConfinedIoContract(FolderTest):
    def test_unsafe_names_are_refused_before_any_write(self):
        for name in ("../x", "/x", "a/../x", "a\0b", "", b"x", None, 7):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unsafe_path"):
                with safeio.confined(self.root, name, write=True):
                    pass
        self.assertEqual(list(self.root.iterdir()), [])

    def test_special_files_are_neither_read_nor_waited_for(self):
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "pipe")
            os.symlink(self.root / "pipe", self.root / "link")
        else:
            (self.root / "pipe").mkdir()
            (self.root / "link").mkdir()
        for name in ("pipe", "link"):
            with self.subTest(name=name), self.assertRaises((OSError, ValueError)):
                with safeio.confined(self.root, name):
                    pass
        self.assertEqual(Snapshot.capture(self.root).files, ())

    def test_descriptor_is_released_when_the_body_is_interrupted(self):
        (self.root / "leaf").write_bytes(b"data")
        with self.assertRaises(KeyboardInterrupt):
            with safeio.confined(self.root, "leaf") as stream:
                fd = stream.fileno()
                raise KeyboardInterrupt
        with self.assertRaises(OSError):
            os.fstat(fd)


class TaskProtocolTests(FolderTest):
    def test_task_fields_have_exact_types(self):
        for name in ("id", "suite", "version", "recipe_digest", "instruction", "grader_kind"):
            with self.subTest(name=name), self.assertRaises(TypeError):
                TaskSpec(**{**SPEC, name: Text(SPEC[name])})
        for name in ("time_ms", "turns"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                TaskSpec(**{**SPEC, name: Number(1)})

    def test_deadline_fits_the_thread_wait(self):
        # Past the platform's limit Thread.join raises after the worker started, and nothing cancels it.
        for value in (task_protocol.__dict__.get("TIME_MS_MAX", 10 ** 12) + 1, 10 ** 14, 10 ** 400):
            with self.subTest(digits=len(str(value))), self.assertRaises(ValueError):
                TaskSpec(**{**SPEC, "time_ms": value})
        self.assertEqual(TaskSpec(**{**SPEC, "time_ms": 86400000}).time_ms, 86400000)

    def test_turn_cap_is_printable_in_a_receipt(self):
        with self.assertRaises(ValueError):
            TaskSpec(**{**SPEC, "turns": 10 ** 5000})

    def test_action_arguments_are_not_a_string(self):
        for args in ("ab", b"ab", {"a": 1}, None):
            with self.subTest(args=args), self.assertRaises(TypeError):
                Action("write", args)

    def test_string_arguments_do_not_become_one_argument_per_character(self):
        env = self.environment(TerminalBenchFixture(), "tb-count")
        with contextlib.suppress(TypeError):
            env.step(Action("write", "ab"))
        self.assertFalse((env.workdir / "a").exists())

    def test_action_tool_is_a_plain_string(self):
        for tool in (Text("finish"), None, 5):
            with self.subTest(tool=tool), self.assertRaises(TypeError):
                Action(tool)

    def test_action_does_not_share_the_callers_list(self):
        args = ["count.txt", "3\n"]
        action = Action("write", args)
        args[1] = "changed"
        self.assertEqual(action.args, ("count.txt", "3\n"))

    def test_action_cost_can_be_written_to_a_receipt(self):
        for cost in (1 << 53, 10 ** 5000):
            with self.subTest(bits=cost.bit_length()), self.assertRaises(ValueError):
                Action.finish(cost)
        self.assertEqual(Action.finish((1 << 53) - 1).cost, (1 << 53) - 1)

    def test_one_unprintable_cost_does_not_lose_the_suite(self):
        class Costly:
            name = "costly"

            def act(self, ctx):
                return Action.finish(10 ** 5000)

        adapter = TerminalBenchFixture()
        rows = supervisor.run_suite([adapter], Costly(), arm="a", k=1, scratch_root=self.root)
        self.assertRegex(merkle_root(rows), "[0-9a-f]{64}")
        self.assertEqual({row["passed"] for row in rows}, {False})

    def test_observation_types(self):
        for ok, text in ((1, "x"), ("False", "x"), (True, None), (True, Text("x"))):
            with self.subTest(ok=ok, text=text), self.assertRaises(TypeError):
                Observation(ok, text)

    def test_snapshot_does_not_share_the_callers_list(self):
        files = [("a", b"1")]
        snapshot = Snapshot(files)
        files.append(("b", b"2"))
        files[0] = ("a", b"changed")
        self.assertEqual(snapshot.files, (("a", b"1"),))

    def test_snapshot_holds_only_immutable_pairs(self):
        for files in ((("a", bytearray(b"1")),), (["a", b"1"],), (("a", "1"),), ((Text("a"), b"1"),), "ab", None):
            with self.subTest(files=files), self.assertRaises(TypeError):
                Snapshot(files)

    def test_snapshot_paths_are_unique(self):
        with self.assertRaises(ValueError):
            Snapshot((("a", b"1"), ("a", b"2")))

    def test_ambiguous_agent_claim_is_no_claim(self):
        for text in ('{"passed":false,"passed":true}', '{"passed":true,"x":NaN}', '{"passed":true,"x":-Infinity}',
                     '{"passed":true,"x":1e999}', '{"passed":true,"x":{"y":1,"y":2}}'):
            with self.subTest(text=text):
                self.assertIsNone(Snapshot(((VERDICT_FILE, text.encode()),)).agent_claim())

    def test_recipe_digest_covers_json_only(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                recipe_digest({"limit": value})


class TaskProtocolContract(FolderTest):
    def test_agent_claim_reads_only_a_plain_verdict(self):
        cases = (('{"passed":true}', True), ('{"passed":false}', False), ('{"passed":1}', None), ("[true]", None),
                 (DEEP, None), ("{", None))
        for text, expected in cases:
            with self.subTest(text=text[:20]):
                self.assertIs(Snapshot(((VERDICT_FILE, text.encode()),)).agent_claim(), expected)
        self.assertIsNone(Snapshot(((VERDICT_FILE, b"\xff"),)).agent_claim())

    def test_no_work_folder_or_thread_error_survives_a_fault(self):
        adapter = TerminalBenchFixture()

        class Broken:
            def act(self, ctx):
                raise MemoryError

        result = supervisor.run_once(adapter, adapter.task("tb-count"), Broken(), 0, "primary", self.root)
        self.assertEqual((result["status"], result["error"], result["passed"]), ("infra_error", "MemoryError", False))
        self.assertEqual(list(self.root.iterdir()), [])


class AdapterTests(FolderTest):
    def grade(self, adapter, task_id, name, data) -> bool:
        task = adapter.task(task_id)
        return adapter.new_grader(task).grade(task, Snapshot(((name, data),)))

    def test_desktop_state_must_be_unambiguous_json(self):
        adapter = OsWorldFixture()
        self.assertTrue(self.grade(adapter, "os-dark-mode", STATE_FILE, b'{"font_pt":11,"theme":"dark"}'))
        for data in (b'{"theme":"light","theme":"dark"}', b'{"theme":"dark","font_pt":NaN}',
                     b'{"theme":"dark","font_pt":1e999}', b'{"theme":"dark","x":-Infinity}'):
            with self.subTest(data=data):
                self.assertFalse(self.grade(adapter, "os-dark-mode", STATE_FILE, data))

    def test_desktop_setting_keeps_its_json_type(self):
        adapter = OsWorldFixture()
        self.assertTrue(self.grade(adapter, "os-font-size", STATE_FILE, b'{"font_pt":14}'))
        self.assertFalse(self.grade(adapter, "os-font-size", STATE_FILE, b'{"font_pt":14.0}'))
        self.assertFalse(adapter.check({"flag": 1}, Snapshot(((STATE_FILE, b'{"flag":true}'),))))

    def test_desktop_tool_writes_only_json(self):
        env = self.environment(OsWorldFixture(), "os-font-size")
        before = env.read_text(STATE_FILE)
        for value in (float("nan"), float("inf")):
            with self.subTest(value=value):
                self.assertFalse(env.step(Action("set", ("font_pt", value))).ok)
                self.assertEqual(env.read_text(STATE_FILE), before)

    def test_deep_desktop_state_is_the_agents_failure_not_the_hosts(self):
        class Nested:
            def act(self, ctx):
                steps = (Action("write", (STATE_FILE, DEEP)), Action("set", ("theme", "dark")))
                return steps[ctx.turn] if ctx.turn < len(steps) else Action.finish()

        adapter = OsWorldFixture()
        result = supervisor.run_once(adapter, adapter.task("os-dark-mode"), Nested(), 0, "primary", self.root)
        self.assertEqual((result["status"], result["error"], result["passed"]), ("finished", None, False))

    def test_patched_source_must_be_text(self):
        adapter = SweBenchFixture()
        good = b"def add(a, b):\n    return a + b\n"
        self.assertTrue(self.grade(adapter, "swe-add", "calc.py", good))
        for data in (b"\xff" + good, good + b"\0", good + b"\xc3("):
            with self.subTest(data=data):
                self.assertFalse(self.grade(adapter, "swe-add", "calc.py", data))

    def test_shell_takes_one_command(self):
        env = self.environment(TerminalBenchFixture(), "tb-greeting")
        self.assertTrue(env.step(Action("shell", ("echo a; b > plain.txt",))).ok)
        self.assertEqual(env.read_text("plain.txt"), "a; b\n")
        for index, text in enumerate(("a\nrm b", "a\rb", "a\0b", "a\x1b[2Jb", "a\x7fb")):
            with self.subTest(text=text):
                result = env.step(Action("shell", (f"echo {text} > out-{index}",)))
                self.assertEqual((result.ok, result.text), (False, "unsupported_command"))
                self.assertFalse((env.workdir / f"out-{index}").exists())


class UiReceiptTests(FolderTest):
    @staticmethod
    def green() -> dict:
        receipt = fixture_receipt(UiE2eFixture._GUI)
        for row in receipt["checks"]:
            row.update(verdict="PASS", code="ok", ms=5)
        receipt["totals"], receipt["verdict"] = recompute(receipt)
        return receipt

    def test_every_receipt_field_is_required_and_no_other_is_taken(self):
        self.assertTrue(project_ui_e2e_receipt(self.green())["ok"])
        for name in ("harness_version", "recursion_commit", "gate", "platform", "latency_ms", "started_at_utc"):
            receipt = self.green()
            del receipt[name]
            with self.subTest(missing=name):
                self.assertFalse(project_ui_e2e_receipt(receipt)["ok"])
        self.assertFalse(project_ui_e2e_receipt({**self.green(), "note": "extra"})["ok"])

    def test_receipt_containers_and_strings_are_exact(self):
        spoofs = {"receipt": Mapping(self.green())}
        for name, make in (("checks", Rows), ("runtime_counters", Mapping), ("totals", Mapping)):
            receipt = self.green()
            receipt[name] = make(receipt[name])
            spoofs[name] = receipt
        spoofs["row"] = self.green()
        spoofs["row"]["checks"][0] = Mapping(spoofs["row"]["checks"][0])
        spoofs["verdict"] = self.green()
        spoofs["verdict"]["checks"][0]["verdict"] = Text("PASS")
        for name, receipt in spoofs.items():
            with self.subTest(name=name):
                self.assertFalse(project_ui_e2e_receipt(receipt)["ok"])

    def test_ambiguous_receipt_text_is_not_graded_green(self):
        adapter = UiE2eFixture()
        task = adapter.task("ui-gui-stop")
        text = json.dumps(self.green(), separators=(",", ":"))

        def grade(data: str) -> bool:
            return adapter.new_grader(task).grade(task, Snapshot(((RECEIPT_FILE, data.encode()),)))

        self.assertTrue(grade(text))
        for data in (text.replace('"verdict":"green"', '"verdict":"red","verdict":"green"'),
                     text.replace('"gui_stop_under_load_max":null', '"gui_stop_under_load_max":NaN'),
                     text.replace('"gui_stop_under_load_max":null', '"gui_stop_under_load_max":1e999')):
            self.assertNotEqual(data, text)
            with self.subTest(size=len(data)):
                self.assertFalse(grade(data))

    def test_deep_receipt_is_a_tool_error(self):
        env = self.environment(UiE2eFixture(), "ui-gui-stop")
        (env.workdir / RECEIPT_FILE).write_text(DEEP, encoding="ascii")
        # The decoder may reject the unterminated array before hitting its recursion limit.
        errors = (Observation(False, "tool_error:ValueError"), Observation(False, "tool_error:JSONDecodeError"))
        for action in (Action("run_check", ("U1.5",)), Action("finalize")):
            with self.subTest(tool=action.tool):
                self.assertIn(env.step(action), errors)


class SignatureTests(unittest.TestCase):
    def test_signature_covers_what_the_reader_sees(self):
        plan, _rows = scorecard()

        class TwoFaced(dict):
            def items(self):
                return plan.items()

        spoof = TwoFaced(plan)
        spoof["alpha"] = "1/2"
        self.assertTrue(register.signature_ok(plan, KEY, KEY_ID))
        self.assertFalse(register.signature_ok(spoof, KEY, KEY_ID))
        nested = dict(plan, bootstrap=TwoFaced(plan["bootstrap"]))
        self.assertFalse(register.signature_ok(nested, KEY, KEY_ID))

    def test_empty_key_signs_nothing(self):
        for key, key_id in ((b"", KEY_ID), ("text", KEY_ID), (None, KEY_ID), (KEY, ""), (KEY, None), (KEY, 5)):
            with self.subTest(key=key, key_id=key_id), self.assertRaises(ValueError):
                register.sign({"a": 1}, key, key_id)

    def test_document_signed_with_an_empty_key_is_refused(self):
        body = {"a": 1, "signature": {"alg": register.SIGNATURE_ALG, "key_id": KEY_ID}}
        value = register.hmac.new(b"", canonical_json(body), hashlib.sha256).hexdigest()
        body["signature"]["value"] = value
        self.assertFalse(register.signature_ok(body, b"", KEY_ID))

    def test_bundle_is_refused_under_an_empty_key(self):
        with self.assertRaises(ValueError):
            verify(bundle.build_bundle(*self.signed_with(b""), b"", KEY_ID), b"")

    @staticmethod
    def signed_with(key: bytes) -> tuple:
        plan, rows = scorecard()
        return register.sign(plan, key, KEY_ID), rows

    def test_field_names_do_not_collide_after_encoding(self):
        signature = register.sign({"1": "x"}, KEY, KEY_ID)["signature"]
        self.assertTrue(register.signature_ok({"1": "x", "signature": signature}, KEY, KEY_ID))
        for name in (1, Text("1")):
            forged = {name: "x", "signature": signature}
            with self.subTest(kind=type(name).__name__):
                with mock.patch.object(register, "canonical_json", return_value=canonical_json(
                        {"1": "x", "signature": {"alg": register.SIGNATURE_ALG, "key_id": KEY_ID}})):
                    self.assertFalse(register.signature_ok(forged, KEY, KEY_ID))

    def test_signed_document_does_not_share_the_callers_values(self):
        body = {"arms": ["a"], "bootstrap": {"seed": "00"}}
        signed = register.sign(body, KEY, KEY_ID)
        body["arms"].append("b")
        body["bootstrap"]["seed"] = "11"
        self.assertTrue(register.signature_ok(signed, KEY, KEY_ID))
        self.assertEqual(signed["arms"], ["a"])

    def test_signature_check_answers_for_unencodable_documents(self):
        signature = {"alg": register.SIGNATURE_ALG, "key_id": KEY_ID, "value": "0" * 64}
        for value in (float("nan"), float("inf"), 10 ** 5000, object(), json.loads("[" * 500 + "]" * 500)):
            with self.subTest(kind=type(value).__name__):
                self.assertIs(register.signature_ok({"x": value, "signature": signature}, KEY, KEY_ID), False)
        self.assertIs(register.signature_ok({"signature": {**signature, 1: 2}}, KEY, KEY_ID), False)


class PlanTests(FolderTest):
    def test_plan_values_are_plain_json(self):
        plan, _rows = scorecard()
        spoofs = {"plan": Mapping(plan), "arms": dict(plan, arms=Rows(plan["arms"])), "k": dict(plan, k=Number(2)),
                  "alpha": dict(plan, alpha=Text("1/20")),
                  "tasks": dict(plan, tasks=[Mapping(task) for task in plan["tasks"]])}
        for name, spoof in spoofs.items():
            with self.subTest(name=name), self.assertRaises(register.PlanError):
                register.validate_plan(spoof)
        self.assertIs(register.validate_plan(plan), plan)

    def test_long_fractions_are_plan_errors(self):
        plan, _rows = scorecard()
        long = "1/" + "9" * 5000
        for bad in (dict(plan, alpha=long), dict(plan, bootstrap=dict(plan["bootstrap"], level=long))):
            with self.assertRaises(register.PlanError):
                register.validate_plan(bad)

    def test_malformed_plan_inputs_are_plan_errors(self):
        task = {"suite": "osworld", "task_id": "t", "task_digest": "1" * 64, "recipe_digest": "2" * 64}
        self.assertEqual(register.make_plan("p", ["a", "b"], [task], 1)["tasks"], [task])
        for tasks, reruns in (([{"suite": "osworld"}], ()), ([{**task, 5: 1}], ()), ([task], [5]), ([task], ["ab"])):
            with self.subTest(tasks=tasks, reruns=reruns), self.assertRaises(register.PlanError):
                register.make_plan("p", ["a", "b"], tasks, 1, reruns=reruns)

    def test_unreadable_plan_bytes_are_plan_errors(self):
        for data in (DEEP.encode(), ('{"a":' * 50000).encode(), "{}", None, Text("{}")):
            with self.subTest(kind=type(data).__name__), self.assertRaises(register.PlanError):
                register.load_signed_plan(data, KEY, KEY_ID)

    def test_plan_is_removed_when_its_folder_cannot_be_flushed(self):
        plan, _rows = scorecard()
        path = str(self.root / "plan.json")
        real, folder = os.open, os.path.dirname(path)

        def opened(target, flags, *args, **kwargs):
            if target == folder:
                raise OSError("folder flush failed")
            return real(target, flags, *args, **kwargs)

        with mock.patch.object(register.os, "name", "posix"), \
                mock.patch.object(register.os, "O_DIRECTORY", 0, create=True), \
                mock.patch.object(register.os, "open", opened):
            with self.assertRaisesRegex(OSError, "folder flush failed"):
                register.write_plan(path, plan, KEY, KEY_ID)
        self.assertEqual(os.listdir(self.root), [])
        signed = register.write_plan(path, plan, KEY, KEY_ID)
        self.assertEqual(Path(path).read_bytes(), canonical_json(signed) + b"\n")


class PlanContract(FolderTest):
    def test_interrupted_write_leaves_no_plan_and_no_descriptor(self):
        plan, _rows = scorecard()
        path = self.root / "plan.json"
        used = []

        def interrupted(fd):
            used.append(fd)
            raise KeyboardInterrupt

        with mock.patch.object(register.os, "fsync", interrupted), self.assertRaises(KeyboardInterrupt):
            register.write_plan(path, plan, KEY, KEY_ID)
        self.assertFalse(path.exists())
        with self.assertRaises(OSError):
            os.fstat(used[0])

    def test_plan_text_is_unambiguous(self):
        plan, _rows = scorecard()
        data = canonical_json(plan)
        self.assertEqual(register.load_signed_plan(data, KEY, KEY_ID), plan)
        for old, new in ((b'"k":2', b'"k":2,"k":2'), (b'"k":2', b'"k":NaN'), (b'"k":2', b'"k":1e999')):
            self.assertIn(old, data)
            with self.subTest(new=new), self.assertRaisesRegex(register.PlanError, "plan_json"):
                register.load_signed_plan(data.replace(old, new, 1), KEY, KEY_ID)


class AuditTests(unittest.TestCase):
    def refused(self, change, code: str) -> None:
        plan, rows = scorecard()
        register.audit(plan, rows)
        change(rows)
        with self.assertRaisesRegex(register.AuditError, code):
            register.audit(plan, rows)

    def test_receipt_strings_and_containers_are_exact(self):
        for name in ("arm", "policy", "status", "seed", "task_digest", "marker"):
            with self.subTest(name=name):
                self.refused(lambda rows: rows[0].update({name: Text(rows[0][name])}), "receipt_semantics")
        self.refused(lambda rows: rows[0].update(attribution=Mapping(rows[0]["attribution"])), "receipt_semantics")

    def test_receipt_subclass_is_refused(self):
        self.refused(lambda rows: rows.__setitem__(0, Mapping(rows[0])), "receipt_keys")

    def test_receipt_field_names_that_are_not_strings(self):
        self.refused(lambda rows: rows[0].update({1: 1}), "receipt_keys")

    def test_projected_rows_are_exact_too(self):
        plan, rows = scorecard()
        self.assertEqual(len(bundle.comparison_rows(plan, rows)), 1)
        rows[0] = Mapping(rows[0])
        with self.assertRaises(register.AuditError):
            bundle.comparison_rows(plan, rows)

    def test_timeout_is_charged_its_whole_budget(self):
        def early(rows):
            row = next(row for row in rows if not row["passed"])
            row.update(status="timeout", elapsed_ms=row["time_ms"] - 1)

        self.refused(early, "receipt_semantics")
        plan, rows = scorecard()
        failed = next(row for row in rows if not row["passed"])
        failed.update(status="timeout", elapsed_ms=failed["time_ms"])
        register.audit(plan, rows)


class AuditContract(unittest.TestCase):
    def test_measurements_are_finite_nonnegative_integers(self):
        for name in ("cost_micros", "elapsed_ms", "turns_used", "time_ms", "turn_cap"):
            for value in (True, -1, 1.0, float("nan"), float("inf"), "1", None):
                plan, rows = scorecard()
                rows[0][name] = value
                with self.subTest(name=name, value=value), self.assertRaises(register.AuditError):
                    register.audit(plan, rows)


class BundleTests(FolderTest):
    def test_archive_names_stay_inside_their_folder(self):
        for name in ("../evil", "/etc/evil", "a/../../evil", "c:evil", "a\\evil", "a\0b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                bundle.zip_bytes({name: b""})

    def test_archive_data_is_bytes(self):
        for data in ("text", bytearray(b"x")):
            with self.subTest(kind=type(data).__name__), self.assertRaises(TypeError):
                bundle.zip_bytes({"entry": data})

    def test_verified_bytes_are_the_given_bytes(self):
        good = archive()

        class Disguised(bytes):
            def __bytes__(self):
                return good

            def __ne__(self, other):
                return False

        self.assertTrue(verify(good)["ok"])
        self.assertTrue(verify(bytearray(good))["ok"])
        with self.assertRaises(verify_bundle.VerifyError):
            verify(Disguised(b"not an archive"))

    def test_manifest_that_is_not_an_object(self):
        for manifest in ([], None, "text", 5, Mapping()):
            with self.subTest(manifest=manifest), self.assertRaisesRegex(verify_bundle.VerifyError, "manifest_keys"):
                verify_bundle.check_manifest_signature(manifest, KEY, KEY_ID)

    def test_bundle_swapped_after_the_check_is_refused(self):
        checked, other = self.root / "bundle.zip", self.root / "other.zip"
        checked.write_bytes(b"checked")
        other.write_bytes(b"other")
        self.assertEqual(verify_bundle._read_file(checked, 100, "bundle"), b"checked")
        real = Path.open
        with mock.patch.object(Path, "open", autospec=True, side_effect=lambda _path, mode: real(other, mode)):
            with self.assertRaisesRegex(verify_bundle.VerifyError, "bundle_not_regular"):
                verify_bundle._read_file(checked, 100, "bundle")

    def run_cli(self, *args, encoding: str = "ascii") -> tuple:
        output = io.TextIOWrapper(io.BytesIO(), encoding=encoding, newline="\n")
        with contextlib.redirect_stdout(output):
            code = verify_bundle.main(list(args))
        output.flush()
        return code, output.buffer.getvalue().decode(encoding)

    def test_cli_refuses_a_path_the_system_cannot_name(self):
        path = self.root / "bundle.zip"
        path.write_bytes(archive())
        for args in (("a\0b", "--fixture-key"), (str(path), "--key-file", "a\0b")):
            with self.subTest(args=args[1:]):
                code, text = self.run_cli(*args)
                self.assertEqual(code, 1)
                self.assertRegex(text, r"\AREFUSED [^\n]+\n\Z")

    def test_cli_reports_any_name_on_an_ascii_console(self):
        code, text = self.run_cli(str(self.root / "missing-\u4e2d.zip"), "--fixture-key")
        self.assertEqual(code, 1)
        self.assertIn("\\u4e2d", text)

    def test_cli_refuses_an_empty_key_file(self):
        plan, rows = scorecard()
        entries = bundle.bundle_entries(plan, rows, KEY, KEY_ID)
        manifest = json.loads(entries["manifest.json"])

        def forge(doc: dict) -> bytes:
            doc = {**doc, "signature": {"alg": register.SIGNATURE_ALG, "key_id": KEY_ID}}
            doc["signature"]["value"] = register.hmac.new(b"", canonical_json(doc), hashlib.sha256).hexdigest()
            return canonical_json(doc) + b"\n"

        entries["plan.json"] = forge(plan)
        entries["SHA256SUMS"] = bundle.sha256sums(entries)
        manifest["plan_sha256"] = hashlib.sha256(entries["plan.json"]).hexdigest()
        manifest["sha256sums_sha256"] = hashlib.sha256(entries["SHA256SUMS"]).hexdigest()
        entries["manifest.json"] = forge(manifest)
        path, key = self.root / "forged.zip", self.root / "key"
        path.write_bytes(bundle.zip_bytes(entries))
        key.write_bytes(b"")
        code, text = self.run_cli(str(path), "--key-file", str(key), "--key-id", KEY_ID)
        self.assertEqual((code, text), (1, "REFUSED manifest_signature_invalid\n"))


class BundleContract(unittest.TestCase):
    def test_ambiguous_documents_are_refused_even_when_signed(self):
        for name, old, new in (("merkle.json", b'"leaf_count":', b'"leaf_count":0,"leaf_count":'),
                               ("merkle.json", b'{"leaf_count":', b'{"a":1e999,"leaf_count":'),
                               ("receipts.jsonl", b'"cost_micros":', b'"cost_micros":NaN,"cost_micros":'),
                               ("merkle.json", b"{", DEEP.encode() + b"{")):
            plan, rows = scorecard()
            entries = bundle.bundle_entries(plan, rows, KEY, KEY_ID)
            self.assertIn(old, entries[name])
            entries[name] = entries[name].replace(old, new, 1)
            entries["SHA256SUMS"] = bundle.sha256sums(entries)
            entries["manifest.json"] = canonical_json(
                bundle.manifest_for(entries, plan, rows, KEY, KEY_ID)) + b"\n"
            with self.subTest(name=name, new=new[:20]), self.assertRaises(verify_bundle.VerifyError):
                verify(bundle.zip_bytes(entries))

    def test_building_does_not_change_the_callers_documents(self):
        plan, rows = scorecard()
        before = copy.deepcopy((plan, rows))
        first = bundle.build_bundle(plan, iter(rows), KEY, KEY_ID)
        self.assertEqual((plan, rows), before)
        self.assertEqual(first, archive())

    def test_task_objects_and_rows_give_one_plan(self):
        task = dataclasses.replace(TerminalBenchFixture().task("tb-count"))
        row = {"suite": task.suite, "task_id": task.id, "task_digest": task.digest(),
               "recipe_digest": task.recipe_digest}
        same = SimpleNamespace(suite=task.suite, id=task.id, digest=task.digest, recipe_digest=task.recipe_digest)
        plans = [register.make_plan("p", ["a", "b"], [entry], 1) for entry in (task, row, tuple(row.values()), same)]
        self.assertEqual(plans, [plans[0]] * 4)


if __name__ == "__main__":
    unittest.main()
