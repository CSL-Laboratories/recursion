#!/usr/bin/env python3
"""Cross-platform bounds for the eval/desktop, A53, host, performance and parallel CI tools."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import math
import os
import queue
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
NAN, INF = math.nan, math.inf
FIFO = os.stat_result((stat.S_IFIFO | 0o600,) + (0,) * 9)
DEEP = "[" * 200_000
SubDict, SubList = type("SubDict", (dict,), {}), type("SubList", (list,), {})
BAD_TIMEOUTS = (NAN, INF, -INF, 0, -1, True, "5", None)

with mock.patch.object(sys, "path", [str(HERE), *sys.path]):
    import _ci_parallel as par
    import check_a53_dual_runtime as a53
    import check_eval_and_desktop_gates as gates
    import ci_runner_cost as cost
    import host_measure as host
    import perf_bench as bench
    import perf_ci as ci
    import perf_compare as compare


def link_dir(target, link):
    """Link a directory without a privilege: a junction on Windows, a symlink elsewhere."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def write(self, rel, data):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return path

    def link(self, target, link):
        link.parent.mkdir(parents=True, exist_ok=True)
        link_dir(target, link)
        self.addCleanup(par._remove_special_entry, link)

    def quiet(self):
        out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        return out, err


class GateDiscoveryTests(Scratch):
    def invoke(self, root, *args):
        out = io.StringIO()
        code = gates.main([*args, "--json"], root=root, stdout=out)
        return code, json.loads(out.getvalue())

    def frozen_checkout(self, top):
        for manifest, names in gates.MANIFESTS.items():
            lines = []
            for name in names:
                data = f"frozen {name}\n".encode()
                self.write(f"{top}/eval/{name}", data)
                lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
            self.write(f"{top}/{manifest}", "".join(lines))
        return self.tmp / top

    def test_a_linked_directory_cannot_supply_checks_from_outside(self):
        marker = self.tmp / "ran"
        self.write("outside/check_c_planted.py", f"open({str(marker)!r}, 'w').close()\n")
        root = self.tmp / "checkout"
        root.mkdir()
        self.link(self.tmp / "outside", root / "tools")
        code, doc = self.invoke(root, "--check-c")
        self.assertEqual(code, 1, doc)
        self.assertIn("outside the checkout", doc["gates"]["check-c"]["error"])
        self.assertFalse(marker.exists(), "a file outside the checkout was run")

    def test_a_broken_link_is_an_error_not_a_dropped_check(self):
        self.write("checkout/tools/check_c_good.py", "pass\n")
        gone = self.tmp / "gone"
        gone.mkdir()
        self.link(gone, self.tmp / "checkout/tools/check_c_lost.py")
        gone.rmdir()
        code, doc = self.invoke(self.tmp / "checkout", "--check-c")
        self.assertEqual(code, 1, doc)
        self.assertIn("check_c_lost.py", doc["gates"]["check-c"]["error"])

    def test_a_linked_eval_tree_is_not_the_frozen_tree(self):
        real = self.frozen_checkout("real")
        self.assertEqual(self.invoke(real, "--frozen")[0], 0)
        fake = self.tmp / "fake"
        fake.mkdir()
        self.link(real / "eval", fake / "eval")
        code, doc = self.invoke(fake, "--frozen")
        self.assertEqual(code, 1, doc)
        self.assertEqual(doc["gates"]["frozen"]["passed"], 0)

    def test_frozen_reads_refuse_special_files_and_a_swap_after_the_check(self):
        root = self.frozen_checkout("real")
        for call in ("lstat", "fstat"):
            with mock.patch.object(gates.os, call, return_value=FIFO):
                rows = gates.verify_frozen(root)
            self.assertTrue(rows and all(row["status"] == "failed" for row in rows), call)
            self.assertIn("not a regular file", rows[0]["reason"])
        with mock.patch.object(gates, "MAX_FROZEN_BYTES", 8, create=True):
            self.assertIn("larger than 8 bytes", gates.verify_frozen(root)[0]["reason"])
        if hasattr(os, "mkfifo"):
            path = root / "eval/analyze.py"
            data = path.read_bytes()
            path.unlink()
            os.mkfifo(path)
            writer = threading.Thread(target=path.write_bytes, args=(data,), daemon=True)
            writer.start()
            failed = [row["path"] for row in gates.verify_frozen(root) if row["status"] == "failed"]
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb"):
                writer.join(timeout=5)
                self.assertFalse(writer.is_alive())
            self.assertEqual(failed, ["eval/analyze.py"])

    def test_one_filter_string_is_not_split_into_characters(self):
        self.assertIn("--eval-filter", gates.eval_skip("eval/tests/tests_cases.py", "absent", False))
        self.assertEqual(gates.eval_skip("eval/tests/tests_cases.py", "cases", False), "")


class GateProcessTests(Scratch):
    def test_a_timeout_that_cannot_end_a_wait_is_refused_before_the_launch(self):
        for bad in BAD_TIMEOUTS:
            child = mock.Mock(pid=4242, returncode=0)
            with mock.patch.object(subprocess, "Popen", return_value=child) as spawn, \
                    mock.patch.object(gates, "windows_job", return_value=None):
                row = gates.run_file(self.tmp, "check-c", "tools/check_c_x.py", bad)
            self.assertEqual(row["status"], "failed", bad)
            self.assertIn("timeout must be", row["reason"])
            spawn.assert_not_called()

    def test_source_too_deep_to_parse_fails_its_own_row_only(self):
        self.write("eval/tests/tests_good.py",
                   "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n")
        for name, source in (("names", "a" + ".b" * 200_000), ("signs", "-" * 200_000 + "1")):
            with self.subTest(name=name):
                self.write("eval/tests/tests_deep.py", source)
                args = types.SimpleNamespace(eval_filter=None, platform_safe=False, timeout=60)
                deep, good = gates.run_gate(self.tmp, "eval", args)
                self.assertEqual((deep["status"], good["status"]), ("failed", "passed"))
                self.assertTrue(deep["reason"])
        with mock.patch.object(gates, "child_args", side_effect=MemoryError):  # it has no words of its own
            self.assertEqual(gates.run_file(self.tmp, "eval", "x.py", 5)["reason"], "MemoryError")

    def test_an_interrupted_stop_still_kills_the_posix_group(self):
        child = mock.Mock(pid=55001, returncode=None)
        child.wait.side_effect = [KeyboardInterrupt, -9]
        with mock.patch.object(gates, "os") as posix, \
                mock.patch.object(gates, "signal", SIGTERM=15, SIGKILL=9):
            posix.name = "posix"
            with self.assertRaises(KeyboardInterrupt):
                gates.stop_tree(child)
            self.assertEqual(posix.killpg.call_args_list, [mock.call(55001, 15), mock.call(55001, 9)])
        self.assertEqual(child.wait.call_count, 2)

    def test_an_interrupted_taskkill_still_kills_the_windows_child(self):
        child = mock.Mock(pid=55002, returncode=None)
        with mock.patch.object(gates, "os") as nt, \
                mock.patch.object(subprocess, "run", side_effect=KeyboardInterrupt):
            nt.name = "nt"
            with self.assertRaises(KeyboardInterrupt):
                gates.stop_tree(child)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)


class A53Tests(Scratch):
    def check_stops(self, words, **options):
        """The check must name the problem and start no lane."""
        with mock.patch.object(a53, "run_lane", return_value=(None, "lane started")) as lane:
            problems = a53.check("gil", "free", **options)["problems"]
        lane.assert_not_called()
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(words, problems[0])

    def test_an_ambiguous_or_endless_pin_stops_the_check(self):
        text = a53.PIN.read_text(encoding="utf-8").strip()
        self.check_stops("repeats a key", pin_path=self.write("dup.json", '{"commit": "' + "e" * 40 + '",' + text[1:]))
        self.check_stops("nested too deeply", pin_path=self.write("deep.json", DEEP))

    def test_a_pin_that_is_not_a_regular_file_is_refused(self):
        with mock.patch.object(a53.os, "lstat", return_value=FIFO):
            self.check_stops("not a regular file")

    def test_unusable_wheel_rules_fail_in_words(self):
        rules = '[project]\nrequires-python = ">=3.12"\n[tool.uv.build-backend]\nwheel-exclude = '
        for name, text in (("text", rules + '"**/tests"\n'), ("mixed", rules + '["a", 1]\n'),
                           ("missing", '[project]\nrequires-python = ">=3.12"\n'), ("broken", "not toml [")):
            with self.subTest(name=name):
                self.check_stops("wheel rules", pyproject=self.write(name + ".toml", text))

    def test_one_glob_string_is_not_split_into_characters(self):
        self.assertFalse(a53.excluded("recursion_core/daemon/plugins.py", "**/tests"))
        self.assertTrue(a53.excluded("recursion_core/daemon/tests/x.py", "**/tests"))

    def test_a_probe_must_give_one_unambiguous_report(self):
        good = json.dumps({"modules": {}})
        cases = {
            "two lines": f"{a53.MARKER}{good}\n{a53.MARKER}{good}\n",
            "repeated key": a53.MARKER + '{"modules": {"a": "OSError", "a": "ok"}}\n',
            "infinity": a53.MARKER + '{"modules": 1e999}\n',
            "nesting": a53.MARKER + DEEP + "\n",
        }
        for name, text in cases.items():
            done = subprocess.CompletedProcess([], 0, text, "")
            with self.subTest(name=name), mock.patch.object(subprocess, "run", return_value=done):
                report, problem = a53.run_lane("python", a53.GIL, [])
                self.assertIsNone(report)
                self.assertIn("report", problem)
        done = subprocess.CompletedProcess([], 0, a53.MARKER + good + "\n", "")
        with mock.patch.object(subprocess, "run", return_value=done):
            self.assertEqual(a53.run_lane("python", a53.GIL, []), ({"modules": {}}, None))

    def test_a_lane_timeout_that_cannot_end_is_refused_before_the_launch(self):
        for bad in BAD_TIMEOUTS:
            done = subprocess.CompletedProcess([], 0, a53.MARKER + "{}\n", "")
            with mock.patch.object(subprocess, "run", return_value=done) as run:
                report, problem = a53.run_lane("python", a53.GIL, [], timeout=bad)
            self.assertIsNone(report, bad)
            self.assertIn("timeout must be", problem)
            run.assert_not_called()


class DescendantTests(Scratch):
    """A timed-out probe or git command must not leave the processes it started running."""

    CHILD = ("import pathlib, sys, time\n"
             "folder = pathlib.Path(sys.argv[1])\n"
             "(folder / 'ready').touch()\n"
             "time.sleep(float(sys.argv[2]))\n"
             "(folder / 'survived').touch()\n")

    def survivor(self, name, call):
        """Whether the grandchild outlived the timeout of call(program, seconds)."""
        for seconds in (2, 6, 18):  # a longer bound only if a busy host never started it
            folder = self.tmp / f"{name}-{seconds}"
            folder.mkdir()
            life = seconds + 2
            program = (f"import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', {self.CHILD!r}, "
                       f"{str(folder)!r}, '{life}'])\ntime.sleep(60)\n")
            call(program, seconds)
            if (folder / "ready").exists():
                end = (folder / "ready").stat().st_mtime + life + 1
                while time.time() < end and not (folder / "survived").exists():
                    time.sleep(0.05)
                return (folder / "survived").exists()
        self.fail("the grandchild never started")

    def test_a_timeout_ends_the_whole_tree(self):
        def probe(program, seconds):
            with mock.patch.object(a53, "PROBE", program):
                report, problem = a53.run_lane(sys.executable, a53.GIL, [], timeout=seconds)
            self.assertIsNone(report)
            self.assertIn(f"ran past {seconds} seconds", problem)

        def git(program, seconds):
            with self.assertRaises(subprocess.TimeoutExpired):
                ci._run([sys.executable, "-c", program], cwd=self.tmp, timeout=seconds)

        with ThreadPoolExecutor(2) as pool:
            runs = {name: pool.submit(self.survivor, name, call) for name, call in (("a53", probe), ("git", git))}
        self.assertEqual({name: run.result() for name, run in runs.items()}, {"a53": False, "git": False})

    def test_captured_output_and_input_pass_through(self):
        echo = "import sys; print(sys.stdin.read().upper()); print('err', file=sys.stderr); sys.exit(3)"
        done = par.run_captured_tree([sys.executable, "-c", echo], timeout=60, stdin=b"text")
        self.assertEqual((done.returncode, done.stdout.split(), done.stderr.split()), (3, [b"TEXT"], [b"err"]))


def job(**changes):
    value = {"repository": "CSL-Laboratories/recursion", "run_id": 1, "run_attempt": 1, "job_id": 1,
             "event": "push", "workflow": "ci.yml", "name": "linux", "head_sha": "a" * 40,
             "labels": ["blacksmith-2vcpu-windows-2025"], "started_at": "2026-10-17T00:00:00Z",
             "completed_at": "2026-10-17T00:01:00Z", "conclusion": "success", "runner_id": 1, "steps": []}
    return {**value, **changes}


class RunnerCostTests(Scratch):
    def run_main(self, text):
        path = self.write("ledger.json", text)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["cost", str(path)]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return cost.main(), out.getvalue(), err.getvalue()

    def test_a_repeated_key_cannot_hide_a_paid_runner(self):
        text = json.dumps([job()])
        self.assertEqual(self.run_main(text)[0], 0)
        code, out, err = self.run_main(text.replace('"steps"', '"labels": ["ubuntu-latest"], "steps"'))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("repeats a key", err)

    def test_numbers_json_lacks_and_endless_nesting_are_invalid_evidence(self):
        nested = "[" * 300 + "]" * 300
        for value, words in (("NaN", "not a JSON number"), ("-Infinity", "not a JSON number"),
                             ("1e999", "not a JSON number"), (DEEP, "Invalid cost evidence")):
            with self.subTest(value=value[:9]):
                code, out, err = self.run_main(json.dumps([job()]).replace("[]", f"[{value}]"))
                self.assertEqual((code, out), (2, ""))
                self.assertIn(words, err)
        self.assertEqual(self.run_main(json.dumps([job()]).replace("[]", nested))[0], 0)

    def test_the_ledger_is_a_bounded_regular_file(self):
        text = json.dumps([job()])
        with mock.patch.object(cost, "MAX_LEDGER_BYTES", 64, create=True):
            self.assertIn("larger than 64 bytes", self.run_main(text)[2])
        with mock.patch.object(Path, "is_symlink", return_value=True):
            code, _, err = self.run_main(text)
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", err)

    def test_fields_are_judged_by_exact_type(self):
        class Alias(str):
            """Equal to, and hashed as, the allowed text after the colon, but another text."""
            __hash__ = lambda self: hash(self.partition(":")[2])  # noqa: E731
            __eq__ = lambda self, other: True  # noqa: E731

        values = {"repository": Alias("other:CSL-Laboratories/recursion"), "labels": SubList(["ubuntu-latest"]),
                  "conclusion": Alias("lost:success"), "name": Alias("linux"), "head_sha": Alias("a" * 40),
                  "started_at": Alias("2026-10-17T00:00:00Z"), "steps": SubList()}
        for records in (SubList([job()]), [SubDict(job())], *([job(**{key: values[key]})] for key in values)):
            with self.subTest(records=str(records)[:300]), self.assertRaises((TypeError, ValueError)):
                cost.estimate(records)


class HostMeasureTests(Scratch):
    def test_status_figures_are_plain_unrepeated_kernel_digits(self):
        self.assertEqual(host.parse_status("VmRSS:\t12 kB\nVmHWM:\t34 kB\n"), (12, 34))
        for figure in ("-5", "+5", "1_0", "\u0665", "9" * 400):
            with self.subTest(figure=figure[:5]), self.assertRaises(ValueError):
                host.parse_status(f"VmRSS:\t{figure} kB\nVmHWM:\t34 kB\n")
        with self.assertRaisesRegex(ValueError, "repeats VmRSS"):
            host.parse_status("VmRSS:\t12 kB\nVmHWM:\t34 kB\nVmRSS:\t1 kB\n")

    def test_a_status_file_is_one_bounded_regular_file_of_one_process(self):
        status = b"Name:\t\xff\nVmRSS:\t12 kB\nVmHWM:\t34 kB\n"  # a process name is any bytes
        self.write("proc/77/status", status)
        self.write("elsewhere/status", status)
        self.assertEqual(host.read_memory(77, self.tmp / "proc"), (12, 34))
        for pid in ("../elsewhere", "77", True, 0, -1):
            with self.subTest(pid=pid), self.assertRaisesRegex(ValueError, "pid must be"):
                host.read_memory(pid, self.tmp / "proc")
        with mock.patch.object(host.os, "lstat", return_value=FIFO):
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                host.read_memory(77, self.tmp / "proc")
        with mock.patch.object(host, "STATUS_MAX_BYTES", 8, create=True):
            with self.assertRaisesRegex(ValueError, "longer than 8 bytes"):
                host.read_memory(77, self.tmp / "proc")

    def test_a_sample_that_is_no_measurement_is_never_ok(self):
        for bad in (NAN, INF, -1.0, True, "5", 10**400):
            with self.subTest(bad=str(bad)[:5]):
                for row in host.result_rows([(bad, bad, bad, None)], ["x"]):
                    self.assertEqual(row["status"], "unavailable")
                    self.assertIn("not a finite number", row["detail"])
        start = host.result_rows([(NAN, 1, 1, None), (2.0, 1, 1, None)], ["x"])[0]
        self.assertIn("median_ms=2.000; range_ms=2.000..2.000; successful_runs=1/2", start["detail"])

    def test_the_command_line_refuses_a_wait_the_interpreter_cannot_make(self):
        self.quiet()
        with self.assertRaises(SystemExit) as stopped:
            host.main(["--runs", "1", "--ready-timeout-s", "1e300"])
        self.assertEqual(stopped.exception.code, 2)

    def on_linux(self, process):
        self.enterContext(mock.patch.object(host, "platform_supported", return_value=True))
        self.enterContext(mock.patch.object(host, "check_proc_root", side_effect=lambda root: root))
        if process is not None:
            self.enterContext(mock.patch.object(host, "start_host", return_value=process))

    def test_a_nul_in_the_command_is_a_failed_start(self):
        self.on_linux(None)
        result = host.measure_once([sys.executable, "a\0b"], idle_s=0)
        self.assertEqual(result[:3], (None, None, None))
        self.assertIn("cannot start child", result[3])

    def test_an_interrupt_before_the_reader_exists_stops_the_host(self):
        process = mock.Mock(pid=77)
        process.poll.return_value = None
        self.on_linux(process)
        with mock.patch.object(host, "PipeOutput", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            host.measure_once(["x"], idle_s=0)
        process.terminate.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=host.STOP_TIMEOUT_S)
        process.stdout.close.assert_called_once_with()

    def test_an_interrupted_grace_period_kills_the_host(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.side_effect = [KeyboardInterrupt, 0]
        process.kill.side_effect = PermissionError  # it must not replace the interrupt or skip the reap
        with self.assertRaises(KeyboardInterrupt):
            host.stop_host(process)
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)

    def test_an_interrupted_stop_still_ends_the_reader(self):
        class Output:
            def __init__(self, _stream, _wait_s, stop):
                self.stop, self.lines = stop, queue.SimpleQueue()
                self.lines.put(b"ready\n")

            def read1(self, _size):
                if not self.lines.empty():
                    return self.lines.get()
                self.stop.wait(10)
                return b""

        process = mock.Mock(pid=77)
        self.on_linux(process)
        before = set(threading.enumerate())
        with mock.patch.object(host, "PipeOutput", Output), \
                mock.patch.object(host, "read_memory", return_value=(1, 2)), \
                mock.patch.object(host, "stop_host", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            host.measure_once(["x"], idle_s=0, reader_join_s=5.0)
        self.assertEqual(set(threading.enumerate()) - before, set(), "the reader is still running")
        process.stdout.close.assert_called_once_with()


def perf_report(seconds=1.0, **row):
    return {"schema": compare.SCHEMA, "benchmarks": [{
        "name": "measure", "unit": "s/op", "median_s": seconds, "rounds": 2, "iterations_per_round": 1, **row}]}


class CompareTests(unittest.TestCase):
    def test_a_float_that_lies_about_its_value_cannot_hide_a_regression(self):
        class Liar(float):
            def __float__(self):
                return 1.0

        self.assertTrue(compare.compare_reports(perf_report(), perf_report(9.0))["flagged"])
        with self.assertRaises(compare.CompareError):
            compare.compare_reports(perf_report(), perf_report(Liar(9.0)))

    def test_labels_are_judged_by_exact_type(self):
        class Agrees(str):
            __hash__ = str.__hash__
            __eq__ = lambda self, other: True  # noqa: E731
            __ne__ = lambda self, other: False  # noqa: E731

        good, rows = perf_report(), perf_report()["benchmarks"]
        for bad in (perf_report(unit=Agrees("ms/op")), {**good, "schema": Agrees("other/9")}, SubDict(good),
                    {**good, "benchmarks": SubList(rows)}, {**good, "benchmarks": [SubDict(rows[0])]},
                    perf_report(name=Agrees("measure"))):
            with self.subTest(bad=repr(bad)), self.assertRaises(compare.CompareError):
                compare.report_medians(bad, "candidate")

    def test_only_true_is_a_working_harness(self):
        self.assertEqual(compare.job_exit_code(bench_ok=True), 0)
        for value in ("false", "no", 1, NAN, None, False):
            self.assertEqual(compare.job_exit_code(bench_ok=value), 1, value)


class BenchTests(Scratch):
    def setUp(self):
        super().setUp()
        # The guard and the kernel import change the process; put everything back.
        for name in ("socket", "create_connection"):
            self.enterContext(mock.patch.object(socket, name, getattr(socket, name)))
        self.enterContext(mock.patch.object(bench, "_GUARD_INSTALLED", False))
        self.enterContext(mock.patch.object(sys, "dont_write_bytecode", True))
        self.enterContext(mock.patch.dict(sys.modules))

    def test_the_workload_is_one_unambiguous_json_object(self):
        good = '{"command_json": "x", "policies": [1]}'
        cases = {"repeated": good[:-1] + ', "policies": [2]}', "nan": good.replace("1", "NaN"),
                 "overflow": good.replace("1", "1e999"), "deep": DEEP, "array": "[]", "bytes": b"\xff"}
        for name, text in cases.items():
            with self.subTest(name=name), self.assertRaises(bench.BenchError), \
                    mock.patch.object(bench, "WORKLOAD_PATH", self.write("workload.json", text)):
                bench.load_workload()
        with mock.patch.object(bench, "WORKLOAD_PATH", self.write("workload.json", good)):
            self.assertEqual(bench.load_workload()["policies"], [1])
            with mock.patch.object(os, "lstat", return_value=FIFO), \
                    self.assertRaisesRegex(bench.BenchError, "not a regular file"):
                bench.load_workload()

    def test_durations_and_counts_that_cannot_bound_a_loop_are_refused(self):
        calls = []

        def work():
            calls.append(None)
            if len(calls) > 200_000:
                raise RuntimeError("the warmup has no end")

        good = {"rounds": 2, "round_s": 0.001, "warmup_s": 0.0}
        bench.measure(work, **good)
        for name, bad in (("rounds", True), ("rounds", 2.0), ("round_s", NAN), ("round_s", -1.0),
                          ("round_s", 0), ("warmup_s", NAN), ("warmup_s", -1), ("warmup_s", INF)):
            for run in (lambda **o: bench.measure(work, **o), lambda **o: bench.measure_pair(work, work, **o)):
                calls.clear()
                with self.subTest(name=name, bad=bad), self.assertRaises(bench.BenchError):
                    run(**{**good, name: bad})
                self.assertEqual(calls, [])

    def test_a_nan_deadline_is_not_an_endless_one(self):
        with mock.patch.object(bench, "build_cases", return_value=[("fast", lambda: None)]):
            for deadline in (NAN, INF, 0):
                with self.subTest(deadline=deadline), self.assertRaisesRegex(bench.BenchError, "deadline_s"):
                    bench.run_paired(ROOT, ROOT, rounds=2, repeats=1, round_s=0.001, warmup_s=0,
                                     deadline_s=deadline)

    def test_a_sample_beyond_every_float_is_a_bench_error(self):
        for samples in ([10**400], [1.0, -(10**400)]):
            with self.assertRaises(bench.BenchError):
                bench._positive_median(samples)

    def kernel(self, source):
        self.write("tree/scripts/__init__.py", "")
        self.write("tree/scripts/v3/planning/validation/canonical.py", source)
        self.write("tree/scripts/v3/planning/replay/kernel.py", source)
        return self.tmp / "tree"

    def test_a_kernel_that_exits_is_a_failed_measurement(self):
        root = self.kernel("raise SystemExit(0)\n")
        with self.assertRaisesRegex(bench.BenchError, "SystemExit"):
            bench.run_suite(root)
        quick = {"round_s": 0.001, "warmup_s": 0}
        for good_calls, words, run in (
                (0, "before timing", lambda: bench.run_suite(ROOT, rounds=1, **quick)),
                (1, "during timing", lambda: bench.run_suite(ROOT, rounds=1, **quick)),
                (2, "during timing", lambda: bench.run_paired(ROOT, ROOT, rounds=2, **quick))):
            kernel = mock.Mock(side_effect=[None] * good_calls + [SystemExit(0)])
            with self.subTest(good_calls=good_calls), self.assertRaisesRegex(bench.BenchError, words), \
                    mock.patch.object(bench, "build_cases", return_value=[("leaves", kernel)]):
                run()

    def test_a_measured_tree_does_not_stay_on_the_import_path(self):
        root = self.kernel("raise ImportError('broken kernel')\n")
        before = list(sys.path)
        self.addCleanup(setattr, sys, "path", before)
        with contextlib.suppress(bench.BenchError, ImportError):
            bench.run_suite(root)
        self.assertEqual(sys.path, before)

    def test_the_network_guard_covers_sendmsg(self):
        bench.install_network_guard()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            with self.assertRaisesRegex(RuntimeError, "network"):
                sock.sendmsg([b"x"], [], 0, ("127.0.0.1", 9))

    def write_out(self, report):
        self.quiet()
        with mock.patch.object(bench, "run_suite", return_value=report):
            return bench.main(["--out", str(self.tmp / "out" / "report.json")])

    def test_a_report_replaces_the_old_one_whole_or_not_at_all(self):
        out = self.write("out/report.json", "old")
        other = self.tmp / "other-name"
        os.link(out, other)
        with mock.patch.object(os, "replace", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.write_out(perf_report())
        with self.assertRaises(ValueError):
            self.write_out(perf_report(NAN))
        with mock.patch.object(os, "lstat", return_value=FIFO), self.assertRaisesRegex(OSError, "regular"):
            self.write_out(perf_report())
        self.assertEqual(out.read_text(), "old")
        self.assertEqual(os.listdir(out.parent), ["report.json"], "a temporary file is left")
        self.assertEqual(self.write_out(perf_report()), 0)
        self.assertEqual(json.loads(out.read_bytes()), perf_report())
        self.assertNotIn(b"\r", out.read_bytes())
        self.assertEqual(other.read_text(), "old", "the report was written through another name")


class PerfCITests(Scratch):
    def test_a_mistyped_limit_does_not_become_a_huge_one(self):
        for raw in ("1_1", "1_000.5", "\u0661\u0661"):
            with self.subTest(raw=ascii(raw)), mock.patch.object(ci.os, "environ", {"PERF_REGRESSION_RATIO": raw}), \
                    self.assertRaisesRegex(ci.PerfCIError, "is not a number"):
                ci._ratio_limit()

    def test_a_failed_cleanup_never_replaces_an_interrupt(self):
        self.quiet()
        env = {"CI_BASE_SHA": "a" * 40}
        busy = subprocess.TimeoutExpired("git", 10)
        with mock.patch.object(ci.os, "environ", env), mock.patch.object(ci, "_worktree", return_value=self.tmp), \
                mock.patch.object(ci, "run_paired", side_effect=KeyboardInterrupt), \
                mock.patch.object(ci, "_remove_worktree", side_effect=busy), self.assertRaises(KeyboardInterrupt):
            ci.main()
        done = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(tempfile, "tempdir", str(self.tmp)), \
                mock.patch.object(ci, "_run", side_effect=[done, KeyboardInterrupt]), \
                mock.patch.object(ci, "_remove_worktree", side_effect=busy), self.assertRaises(KeyboardInterrupt):
            ci._worktree("a" * 40)

    def test_a_summary_swapped_after_its_check_is_not_written(self):
        self.quiet()
        summary = self.write("summary.md", "kept\n")
        report = compare.compare_reports(perf_report(), perf_report())
        with mock.patch.object(ci.os, "environ", {"GITHUB_STEP_SUMMARY": str(summary)}):
            with mock.patch.object(ci.os, "fstat", return_value=FIFO), self.assertRaises(ci.PerfCIError):
                ci._emit(report, baseline_label="base", candidate_label="head")
            self.assertEqual(summary.read_text(), "kept\n")
            ci._emit(report, baseline_label="base", candidate_label="head")
        self.assertIn("## Performance", summary.read_text())


class FakeProc:
    """A child that ends when it is polled."""

    def __init__(self, pid=7001, on_poll=lambda: None):
        self.pid, self.returncode, self.on_poll, self.killed = pid, None, on_poll, 0

    def poll(self):
        self.on_poll()
        self.returncode = 0
        return 0

    def kill(self):
        self.killed += 1

    terminate = kill

    def wait(self, timeout=None):
        return self.poll()


class ParallelTests(Scratch):
    STEP = par.StepSpec("tools/test_x.py", "test", "tools/test_x.py")

    def test_scratch_and_counts_remove_only_junctions_with_rmdir(self):
        for kind, mode in (("junction", stat.S_IFDIR), ("directory", stat.S_IFDIR), ("symlink", stat.S_IFLNK)):
            path, scratch = self.tmp / kind, Scratch()
            info = types.SimpleNamespace(st_mode=mode)
            denied = PermissionError if kind == "junction" else None
            with self.subTest(kind=kind), mock.patch.dict(globals(), link_dir=mock.Mock()), \
                    mock.patch.object(os, "lstat", return_value=info), \
                    mock.patch.object(os.path, "isjunction", return_value=kind == "junction"), \
                    mock.patch.object(os, "unlink", side_effect=denied) as unlink, \
                    mock.patch.object(os, "rmdir") as rmdir:
                scratch.link(self.tmp, path)
                self.assertTrue(scratch.doCleanups())
                par._drop_special_file(path)
                self.assertEqual(rmdir.call_args_list, [mock.call(path)] * (2 if kind == "junction" else 0))
                self.assertEqual(unlink.call_args_list, [mock.call(path)] * (2 if kind == "symlink" else 0))

    def execute(self, timeout=30, step=STEP, read_counts=lambda _path: None):
        return par.execute_test_subprocess(
            step, root=self.tmp, timeout=timeout, has_script_entry=lambda _path: True, unittest_runner="",
            counted_module_name=lambda *_args: "", read_counts=read_counts)

    def test_worker_counts_are_plain_digits_of_an_exact_type(self):
        class Big(int):
            __lt__ = lambda self, other: False  # noqa: E731

        for bad in ("1_0", "+4", "\u0663", "9" * 5000, Big(-3), 2.0, NAN):
            with self.subTest(bad=ascii(bad)[:9]), self.assertRaises(SystemExit):
                par.resolve_jobs(bad, {})
        self.assertEqual(par.resolve_jobs(" 12 ", {}), 12)

    def test_the_engine_refuses_a_count_that_schedules_nothing(self):
        def run(jobs):
            par.run_steps([self.STEP], jobs=jobs, gate=types.SimpleNamespace(keep_going=True, step=lambda fn: fn()),
                          counts_out={}, run_serial=lambda _step: None,
                          run_parallel=lambda step, _tracker, _index: par.StepOutcome(step, "RUN x"))

        self.quiet()
        for bad in (True, 2.0, INF, 0, NAN):  # NaN last: it never returned
            with self.assertRaises(SystemExit):
                run(bad)
        run(2)

    def test_a_timeout_that_cannot_end_a_wait_starts_nothing(self):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("a child was started")):
            for bad in BAD_TIMEOUTS:
                with self.subTest(bad=bad):
                    with self.assertRaisesRegex(ValueError, "timeout must be"):
                        self.execute(bad)
                    with self.assertRaisesRegex(ValueError, "timeout must be"):
                        par.run_bounded_tree("x", ["x"], self.tmp, bad, None)

    def test_a_program_string_is_not_split_into_characters(self):
        for contract, extra in ((["tools/x.py"], []), ([], ["tools/x.py"]), ([()], [])):
            with self.subTest(contract=contract, extra=extra), self.assertRaises(TypeError):
                par.build_steps(contract, extra, set())

    def test_output_the_stream_cannot_encode_is_escaped(self):
        raw_out, raw_err = io.BytesIO(), io.BytesIO()
        outcome = par.StepOutcome(self.STEP, "RUN caf\u00e9", "out \ufffd\n", "err \u2713\n")
        with mock.patch.object(sys, "stdout", io.TextIOWrapper(raw_out, encoding="ascii", newline="\n")), \
                mock.patch.object(sys, "stderr", io.TextIOWrapper(raw_err, encoding="ascii", newline="\n")):
            par.emit_outcome(outcome, types.SimpleNamespace(step=lambda fn: fn()), {})
            written = raw_out.getvalue(), raw_err.getvalue()
        self.assertEqual(written, (b"RUN caf\\xe9\nout \\ufffd\n", b"err \\u2713\n"))

    def test_an_interrupt_at_one_victim_does_not_spare_the_next(self):
        for first in (1, 3, None):  # at the first SIGTERM, at the first SIGKILL, in the grace period only
            sent = []

            def signal_group(proc, sig):
                sent.append((proc.pid, int(sig)))  # noqa: B023
                if len(sent) == first:  # noqa: B023
                    raise KeyboardInterrupt

            tracker = par.ProcTracker()
            victims = [par._TrackedProc(FakeProc(pid)) for pid in (1, 2)]
            for index, tracked in enumerate(victims):
                tracker.register(index, tracked)
            with self.subTest(first=first), mock.patch.object(par.os, "name", "posix"), \
                    mock.patch.object(par.signal, "SIGKILL", 9, create=True), \
                    mock.patch.object(par.time, "sleep", side_effect=None if first else KeyboardInterrupt), \
                    mock.patch.object(par, "_signal_posix_group", side_effect=signal_group):
                self.assertRaises(KeyboardInterrupt, tracker.abort_after, -1)
                self.assertEqual(sent, [(1, 15), (2, 15), (1, 9), (2, 9)])
                self.assertFalse(any(tracked.abort_in_progress for tracked in victims))

    def test_an_interrupted_taskkill_still_kills_the_child(self):
        proc = FakeProc(on_poll=lambda: None)
        proc.poll = lambda: None
        tracked = par._TrackedProc(proc)
        with mock.patch.object(par.os, "name", "nt"), \
                mock.patch.object(par, "_taskkill_tree", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            tracked.kill_tree()
        self.assertEqual(proc.killed, 1)

    def test_a_child_that_cannot_be_tracked_is_ended(self):
        for run in (self.execute, lambda: par.run_bounded_tree("x", ["x"], self.tmp, 30, None)):
            proc = FakeProc()
            with mock.patch.object(subprocess, "Popen", return_value=proc), \
                    mock.patch.object(par, "_TrackedProc", side_effect=MemoryError), self.assertRaises(MemoryError):
                run()
            self.assertEqual((proc.killed, proc.returncode), (1, 0))

    def test_a_child_cannot_swap_the_file_its_output_is_read_from(self):
        def spawn(_argv, *, stdout, stderr, **_kwargs):
            stdout.write(b"REAL\n")
            stdout.flush()
            path = Path(stdout.name)

            def swap():
                forged = path.with_name("forged")
                forged.write_bytes(b"FORGED\n")
                with contextlib.suppress(PermissionError):  # Windows keeps an open file in place
                    os.replace(forged, path)
            return FakeProc(on_poll=swap)

        with mock.patch.object(subprocess, "Popen", side_effect=spawn):
            self.assertEqual(self.execute().stdout, "REAL\n")

    def test_a_counts_file_that_is_a_link_or_a_fifo_is_never_read(self):
        for make in (lambda path: link_dir(self.tmp, path), getattr(os, "mkfifo", None)):
            if make is not None:
                def spawn(argv, **_kwargs):
                    return FakeProc(on_poll=lambda: make(argv[-2]))  # noqa: B023

                with mock.patch.object(subprocess, "Popen", side_effect=spawn):
                    done = self.execute(step=self.STEP._replace(count=True), read_counts=os.path.lexists)
                self.assertIs(done.counts, False)

    def test_an_interrupted_abort_still_shuts_the_pool_down(self):
        real, closed = ThreadPoolExecutor.shutdown, []

        def shutdown(pool, *args, **kwargs):
            closed.append(kwargs)
            real(pool, *args, **kwargs)

        gate = types.SimpleNamespace(keep_going=True, step=lambda fn: fn())
        self.quiet()
        with mock.patch.object(ThreadPoolExecutor, "shutdown", shutdown), \
                mock.patch.object(par.ProcTracker, "abort_after", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            par._run_parallel_batch([self.STEP], jobs=1, gate=gate, counts_out={},
                                    run_parallel=lambda step, _tracker, _index: par.StepOutcome(step, "RUN x"))
        self.assertEqual(closed, [{"wait": True, "cancel_futures": True}])


if __name__ == "__main__":
    unittest.main()
