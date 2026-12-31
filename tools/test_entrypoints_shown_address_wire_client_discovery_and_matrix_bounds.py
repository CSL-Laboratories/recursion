"""Regression tests for CLI, display, conformance I/O, test discovery and runtime reports."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, "path", [str(ROOT), str(ROOT / "core"), *sys.path]):
    from recursion_core import _entrypoints as entry, shown_address as display
    from tools import _ci_discovery as discovery, perf_runtime_matrix as matrix


def _load_wire():
    # These tests cover the client's own I/O and traversal code. Keep the optional
    # schema engine out of the test process, including its validator registration.
    spec = importlib.util.spec_from_file_location("wire_io", ROOT / "conformance" / "wire_client.py")
    module = importlib.util.module_from_spec(spec)
    imports = {name: mock.MagicMock() for name in (
        "jsonschema", "jsonschema.exceptions", "referencing", "referencing.jsonschema",
    )}
    imports["jsonschema.exceptions"].SchemaError = ValueError
    with mock.patch.dict(sys.modules, imports), mock.patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(module)
    return module


wire = _load_wire()


def assert_serialized(test, module, name, first, second):
    """Signal either contention or entry so a slow worker cannot produce a false pass."""
    attempted = threading.Event()
    entered = threading.Event()
    errors = []
    lock = getattr(module, name, threading.RLock())

    class ObservedLock:
        def __enter__(self):
            if not lock.acquire(blocking=False):
                attempted.set()
                lock.acquire()

        def __exit__(self, *exc):
            lock.release()

    def mark():
        entered.set()
        attempted.set()

    def run():
        try:
            second(mark)
        except BaseException as exc:
            errors.append(exc)
            attempted.set()

    worker = threading.Thread(target=run)

    def check():
        worker.start()
        test.assertTrue(attempted.wait(5))
        test.assertFalse(entered.is_set())

    with mock.patch.object(module, name, ObservedLock(), create=True):
        try:
            first(check)
        finally:
            if worker.ident is not None:
                worker.join(5)
        test.assertFalse(worker.is_alive())
        test.assertEqual(errors, [])
        test.assertTrue(entered.is_set())


class ScratchTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))


class EntryTests(unittest.TestCase):
    def setUp(self):
        self.out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def test_main_rejects_invalid_arguments_before_dispatch(self):
        with mock.patch.object(entry, "_local_serve", return_value=0) as serve:
            for argv in ([None], ["local-serve", 7], ["local-serve", "bad\0path"], b"serve"):
                with self.subTest(argv=argv):
                    self.assertEqual(entry.main(argv), entry.EXIT_USAGE)
            serve.assert_not_called()
        self.assertNotIn("bad", self.err.getvalue())

    def test_serve_rejects_scalar_argv_on_both_platform_paths(self):
        with mock.patch.object(entry, "_local_serve", return_value=0) as local, \
                mock.patch.object(entry, "_daemon_build", return_value=True), mock.patch("os.execv") as execute:
            for linux in (True, False):
                with self.subTest(linux=linux), mock.patch.object(entry, "_linux", return_value=linux):
                    self.assertEqual(entry.serve("--once"), entry.EXIT_USAGE)
            local.assert_not_called()
            execute.assert_not_called()

    def test_daemon_argv_refuses_invalid_exec_vectors(self):
        for program, args in (("", []), ("p\0", []), ("p", "-q"), ("p", [False]), ("p", ["a\0"])):
            with self.subTest(program=program, args=args), self.assertRaises(ValueError):
                entry.daemon_argv(program, args)

    def test_invalid_interpreter_never_reaches_exec(self):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch.object(entry, "_daemon_build", return_value=True), \
                mock.patch.object(sys, "executable", sys.executable + "\0"), mock.patch("os.execv") as execute:
            self.assertEqual(entry.serve([]), entry.EXIT_REFUSED)
            execute.assert_not_called()
            self.assertEqual(json.loads(self.out.getvalue())["code"], "interpreter_unknown")

    def test_unencodable_exec_argument_uses_existing_refusal(self):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch.object(entry, "_daemon_build", return_value=True), \
                mock.patch("os.execv", side_effect=UnicodeError("bad text")):
            self.assertEqual(entry.serve(["arg"]), entry.EXIT_REFUSED)
        self.assertEqual(json.loads(self.out.getvalue())["code"], "interpreter_unknown")

    def test_subcommand_options_do_not_accept_prefixes(self):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.setup.observe.command", return_value=0) as observe:
            self.assertEqual(entry.main(["observe", "--js"]), entry.EXIT_USAGE)
            observe.assert_not_called()

    def test_local_serve_rejects_invalid_port_before_forwarding(self):
        with mock.patch.object(entry, "_local_serve", return_value=0) as serve:
            for port in (True, False, 0.0, -1, 65536):
                with self.subTest(port=port):
                    self.assertEqual(entry._handle_local_serve(SimpleNamespace(gui_port=port)), entry.EXIT_USAGE)
            serve.assert_not_called()

    def test_observe_requires_a_boolean(self):
        with mock.patch("recursion_core.setup.observe.command", return_value=0) as observe:
            self.assertEqual(entry._handle_observe(SimpleNamespace(json=1)), entry.EXIT_USAGE)
            observe.assert_not_called()

    def test_human_captures_cannot_overlap(self):
        def capture(callback):
            entry._as_human(lambda _: callback(), SimpleNamespace())

        assert_serialized(self, entry, "_HUMAN_LOCK", capture, capture)
        self.assertIs(sys.stdout, self.out)

    def test_human_capture_restores_streams_and_closes_buffer_on_interrupt(self):
        args = SimpleNamespace(out=io.StringIO())
        original = args.out
        captures = []

        def interrupt(parsed):
            captures.append(parsed.out)
            self.assertIs(parsed.out, sys.stdout)
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            entry._as_human(interrupt, args)
        self.assertIs(sys.stdout, self.out)
        self.assertIs(args.out, original)
        self.assertTrue(captures[0].closed)


class AddressTests(unittest.TestCase):
    def test_bare_scheme_is_one_name(self):
        self.assertEqual(display.shown_address("https://h", schemes="https"), "https://h")
        self.assertNotIn("h://host", display.shown_address("h://host", schemes="https"))

    def test_untrusted_scheme_and_type_names_cannot_supply_diagnostic_text(self):
        for bad in ("user@host", "line\nbreak", "http://example", 42):
            with self.subTest(bad=bad):
                self.assertEqual(display.shown_address("ftp://h", schemes=(bad,)), display._UNREADABLE)
                self.assertEqual(display.shown_address("https://h", schemes=("https", bad)), display._UNREADABLE)
        self.assertEqual(display.shown_address(type("user@host", (), {})()), display._UNREADABLE)

    def test_subclass_cannot_replace_the_sign_in_during_strip(self):
        class Substitution(str):
            def strip(self, *args):
                return "https://standin"

        value = Substitution("https://standin@example.org")
        self.assertTrue(display.holds_sign_in(value))
        self.assertNotIn("standin", display.shown_address(value, schemes=("https",)))

    def test_hidden_input_does_not_enter_urllib_cache(self):
        urllib.parse.urlsplit.cache_clear()
        self.addCleanup(urllib.parse.urlsplit.cache_clear)
        display.shown_address("http://u:standin@host/p?q=x")
        self.assertEqual(urllib.parse.urlsplit.cache_info().currsize, 0)

    def test_empty_port_is_not_a_valid_origin(self):
        for value in ("http://h:", "https://[::1]:/path"):
            with self.subTest(value=value):
                self.assertIn("a port that is not a number", display.shown_address(value))


class WireTests(ScratchTest):
    def test_exact_integer_byte_budget(self):
        class Limit(int):
            pass

        path = self.root / "x.json"
        path.write_bytes(b"{}")
        with self.assertRaises(wire.ConformanceError):
            wire.read_json(path, max_bytes=Limit(2))

    def test_invalid_path_types_raise_the_client_error(self):
        for path, root in ((None, None), (self.root / "x.json", False)):
            with self.subTest(path=path, root=root), self.assertRaises(wire.ConformanceError):
                wire.read_json(path, root=root)

    def test_directory_close_failure_does_not_leak_the_leaf(self):
        for error in (OSError, KeyboardInterrupt):
            closed = []

            def close(fd):
                closed.append(fd)
                if fd == 21:
                    raise error

            with self.subTest(error=error), mock.patch.object(os, "O_DIRECTORY", 0, create=True), \
                    mock.patch.object(os, "O_NOFOLLOW", 0, create=True), \
                    mock.patch.object(os, "open", side_effect=[21, 22]), mock.patch.object(os, "close", close):
                with self.assertRaises(error):
                    wire._open_contained(self.root, Path("x.json"), 0)
                self.assertEqual(closed, [21, 22])

    def test_mixed_paths_cannot_resolve_away_a_link_inside_root(self):
        target = self.root / "target.json"
        target.write_bytes(b"{}")
        link = self.root / "link.json"
        # A mixed absolute root and relative target take the fallback path.
        with contextlib.chdir(self.root), mock.patch.object(Path, "resolve", autospec=True) as resolve, \
                mock.patch.object(wire, "_is_link", side_effect=lambda p: p.name == link.name):
            resolve.side_effect = lambda p: target if p.name == link.name else p.absolute()
            with self.assertRaises(wire.ConformanceError):
                wire._check_under(Path(link.name), self.root)

    def test_optional_vectors_index_must_be_regular_when_present(self):
        (self.root / "vectors" / "index.json").mkdir(parents=True)
        with self.assertRaises(wire.ConformanceError):
            wire.load_vectors(self.root)

    def test_fixture_and_vector_inventory_reject_non_files(self):
        for folder, scan in (("fixtures/good", wire.fixture_files), ("vectors", wire.vector_files)):
            (self.root / folder / "not-a-file.json").mkdir(parents=True)
            with self.subTest(folder=folder), self.assertRaises(wire.ConformanceError):
                scan(self.root)

    def test_inventory_reports_directory_read_errors(self):
        for folder, scan in (("fixtures/good", wire.fixture_files), ("vectors", wire.vector_files)):
            (self.root / folder).mkdir(parents=True)
            with self.subTest(folder=folder), mock.patch("os.scandir", side_effect=PermissionError), \
                    self.assertRaises(wire.ConformanceError):
                scan(self.root)

    def test_index_cannot_count_the_same_fixture_or_vector_twice(self):
        for name, row in (("fixtures", dict(file="good/a.json", schema="s.json", shows="a")),
                          ("vectors", dict(file="a.json", rule="event.page", shows="a"))):
            folder = self.root / name
            folder.mkdir()
            (folder / "index.json").write_text(json.dumps({name: [row, row]}), encoding="ascii")
            load = wire.load_index if name == "fixtures" else wire.load_vectors
            with self.subTest(name=name), self.assertRaises(wire.ConformanceError):
                load(self.root)

    def test_deep_record_walk_keeps_order_without_recursion(self):
        first = dict(approval_id="1", effect={}, digest={}, rendered={})
        second = dict(first, approval_id="2")
        value = first
        for _ in range(sys.getrecursionlimit() + 10):
            value = {"nested": [value]}
        self.assertEqual(list(wire.approvals_in([value, second])), [first, second])

    def test_cyclic_record_is_rejected(self):
        cycle = []
        cycle.append(cycle)
        with self.assertRaises(wire.ConformanceError):
            list(wire.events_in(cycle))

    def test_deep_errors_return_all_the_context(self):
        error = SimpleNamespace(context=[])
        depth = sys.getrecursionlimit() + 10
        for _ in range(depth):
            error = SimpleNamespace(context=[error])
        validator = SimpleNamespace(iter_errors=lambda _: [error])
        self.assertEqual(len(wire.error_objects(validator, {})), depth + 1)

    def test_missing_schema_directory_is_not_an_empty_schema_set(self):
        with self.assertRaises(wire.ConformanceError):
            wire.SchemaSet(self.root / "absent")

    def test_nested_schema_errors_have_the_client_error_type(self):
        path = self.root / "x.json"
        path.write_text(json.dumps({"$schema": wire.DIALECT, "$id": path.name}), encoding="ascii")
        with mock.patch.object(wire.Draft202012Validator, "check_schema", side_effect=RecursionError), \
                self.assertRaises(wire.ConformanceError):
            wire.SchemaSet(self.root)

    def test_empty_schema_reference_is_not_a_fixture_target(self):
        path = self.root / "fixtures" / "index.json"
        path.parent.mkdir()
        entry = dict(file="good/a.json", schema="", shows="a")
        path.write_text(json.dumps({"fixtures": [entry]}), encoding="ascii")
        with self.assertRaises(wire.ConformanceError):
            wire.load_index(self.root)

    def test_deep_schema_reference_walk(self):
        schemas = wire.SchemaSet(self.root)
        node = {"$ref": "target.json"}
        for _ in range(sys.getrecursionlimit() + 5):
            node = {"items": node}
        schemas.schemas["x.json"] = node
        self.assertEqual(list(schemas.refs()), [("x.json", "target.json")])

    def test_schema_set_owns_its_input(self):
        supplied = {"one.json": {"required": ["a"]}}
        schemas = wire.SchemaSet(self.root, _schemas=supplied)
        supplied["one.json"]["required"].clear()
        self.assertEqual(schemas.schemas["one.json"]["required"], ["a"])

    def test_rule_is_restored_even_if_mutation_is_interrupted(self):
        class Interrupted(dict):
            def __delitem__(self, key):
                super().__delitem__(key)
                raise KeyboardInterrupt

        node = Interrupted(const=7)
        rule = wire.Rule("const", "x.json", "", node)
        with self.assertRaises(KeyboardInterrupt), rule.taken_away():
            self.fail("interruption expected")
        self.assertEqual(node, {"const": 7})


class DiscoveryTests(ScratchTest):
    def test_globstar_chain_uses_no_recursive_calls(self):
        n = sys.getrecursionlimit() + 10
        path = "a/" * n + "test_x.py"
        self.assertTrue(discovery.glob_matches(path, "**/a/" * n + "test_*.py"))

    def test_scalar_patterns_are_not_character_alternatives(self):
        entries = [("tools/test_x.py", True), ("unrelated.py", True)]
        self.assertEqual(discovery.glob_suite_tests_from(entries, "tools/*.py"), ["tools/test_x.py"])

    def test_skip_name_is_not_a_substring_search(self):
        (self.root / "env").mkdir()
        (self.root / "env" / "test_keep.py").touch()
        self.assertEqual(discovery.walk_test_entries(self.root, skip_dir_names=".venv"),
                         [("env/test_keep.py", True)])

    def test_skip_selection_is_snapshotted_before_scanning(self):
        skip = {"build"}
        (self.root / "build").mkdir()
        (self.root / "build" / "test_ignore.py").touch()

        def scan(path):
            skip.clear()
            return os.scandir(path)

        self.assertEqual(discovery.walk_test_entries(self.root, skip_dir_names=skip, scandir=scan), [])

    def test_windows_directory_junction_is_not_descended(self):
        junction = SimpleNamespace(name="loop", is_symlink=lambda: False, is_junction=lambda: True,
                                   is_dir=lambda **kw: True)
        scan = mock.Mock(side_effect=[contextlib.nullcontext([junction]), AssertionError("followed junction")])
        self.assertEqual(discovery.walk_test_entries(self.root, skip_dir_names=(), scandir=scan), [])

    def test_non_boolean_file_flag_cannot_select_a_test(self):
        with self.assertRaises(ValueError):
            discovery.glob_suite_tests_from([("test_a.py", 1)], ["*.py"])

    def test_nul_paths_and_patterns_cannot_enter_inventory(self):
        for path, pattern in (("test.py", "*.py\0"), ("test\0.py", "*.py")):
            with self.subTest(path=path), self.assertRaises(ValueError):
                discovery.glob_suite_tests_from([(path, True)], [pattern])

    def test_inventory_rejects_scalar_path_lists(self):
        for name in ("discovered", "globbed", "exclude", "required"):
            args = dict(discovered=[], globbed=[], exclude=set(), required=set())
            args[name] = "test.py"
            with self.subTest(name=name), self.assertRaises(ValueError):
                discovery.classify_tests(**args)


class MatrixTests(ScratchTest):
    def setUp(self):
        super().setUp()
        self.case = "tui_damage_merge"
        self.batch = [dict(case=self.case, native_mode="python", ns=1.5, output="[]",
                           payload_bytes=25, size=size) for size in matrix.CASES[self.case]]
        self.report = dict(schema=matrix.SCHEMA, benchmarks=[
            dict(case=self.case, native_mode="python", median_ns=10, payload_bytes=25,
                 result_digest="a" * 64, size=64)
        ])

    def test_invalid_counts_fail_before_sampling(self):
        with mock.patch.object(matrix, "_round", side_effect=AssertionError("started work")):
            for field in ("rounds", "iterations"):
                for value in (True, 1.5, float("nan"), float("inf")):
                    with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                        matrix.run_matrix([self.case], in_process=True, **{field: value})

    def test_bare_case_name_is_not_iterated(self):
        with mock.patch.object(matrix, "_round", return_value=self.batch) as measure:
            matrix.run_matrix(self.case, mode="python", rounds=1, in_process=True)
        self.assertEqual(list(measure.call_args.args[0]), [self.case])

    def test_invalid_execution_options_cannot_change_process_settings(self):
        with mock.patch.object(matrix, "_round", side_effect=AssertionError("started work")):
            with self.assertRaises(ValueError):
                matrix.run_matrix([self.case], in_process=1)
        with self.assertRaises(ValueError):
            matrix.run_matrix(None)

    def test_non_text_case_rejected_before_set_lookup(self):
        with self.assertRaises(ValueError):
            matrix.run_matrix([[]])

    def test_summarizing_does_not_reorder_the_samples(self):
        samples = [2, 1]
        matrix._summary({}, samples)
        self.assertEqual(samples, [2, 1])

    def test_worker_rows_remain_reusable(self):
        snapshot = copy.deepcopy(self.batch)
        with mock.patch.object(matrix, "_child", return_value=self.batch):
            report = matrix.run_matrix([self.case], mode="python", rounds=2)
        self.assertEqual(self.batch, snapshot)
        self.assertEqual([r["rounds"] for r in report["benchmarks"]], [2, 2])

    def test_each_round_requires_every_requested_size_once(self):
        for defect in ("missing", "duplicate", "size", "mode", "payload"):
            first = copy.deepcopy(self.batch)
            second = copy.deepcopy(first)
            if defect == "missing":
                second.pop()
            elif defect == "duplicate":
                second.append(second[0].copy())
            elif defect == "size":
                second[0]["size"] = 123
            elif defect == "mode":
                second[0]["native_mode"] = "native"
            else:
                second[0]["payload_bytes"] += 1
            with self.subTest(defect=defect), mock.patch.object(matrix, "_child", side_effect=[first, second]), \
                    self.assertRaises(ValueError):
                matrix.run_matrix([self.case], mode="python", rounds=2)

    def test_modes_must_measure_equal_payloads(self):
        native = [dict(row, native_mode="native", payload_bytes=26) for row in self.batch]
        with mock.patch.object(matrix, "_child", side_effect=[self.batch, native]), self.assertRaises(ValueError):
            matrix.run_matrix([self.case], rounds=1)

    def test_invalid_worker_measurements_cannot_reach_statistics(self):
        for value in (True, 0, -1, float("nan"), float("inf"), 1e-320):
            batch = copy.deepcopy(self.batch)
            batch[0]["ns"] = value
            with self.subTest(value=value), mock.patch.object(matrix, "_child", return_value=batch), \
                    self.assertRaises(ValueError):
                matrix.run_matrix([self.case], mode="python", rounds=1)

    def test_comparison_validates_identity_and_numeric_fields(self):
        for field, value in (("case", []), ("case", ""), ("size", True), ("size", -1),
                             ("size", 64.0), ("native_mode", "both"), ("payload_bytes", False),
                             ("payload_bytes", -1), ("median_ns", 10 ** 400)):
            report = copy.deepcopy(self.report)
            report["benchmarks"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                matrix.compare_reports(report, report)

    def test_malformed_benchmark_fails_as_validation_error(self):
        for row in (None, [], {}, "row"):
            report = dict(self.report, benchmarks=[row])
            with self.subTest(row=row), self.assertRaises(ValueError):
                matrix.compare_reports(report, report)

    def test_comparison_snapshot_survives_caller_mutation(self):
        saved = matrix._index(self.report)
        self.report["benchmarks"][0]["median_ns"] = 0
        self.assertEqual(saved[(self.case, 64)]["median_ns"], 10)

    def test_unrepresentable_speedup_does_not_escape(self):
        head = copy.deepcopy(self.report)
        for ns, other in ((1e308, 1e-308), (1e-308, 1e308)):
            self.report["benchmarks"][0]["median_ns"] = ns
            head["benchmarks"][0]["median_ns"] = other
            with self.subTest(ns=ns), self.assertRaises(ValueError):
                matrix.compare_reports(self.report, head)

    def compare_cli(self, path):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            code = matrix.main(["--compare", str(path), str(path)])
        self.assertEqual(code, 1)
        self.assertIn("PERF_RUNTIME_FAIL", err.getvalue())

    def test_compare_refuses_duplicate_keys_and_nonfinite_metadata(self):
        path = self.root / "base.json"
        for extra in ('"a":1,"a":2', '"a":NaN', '"a":1e999'):
            with self.subTest(extra=extra):
                path.write_text(json.dumps(self.report)[:-1] + "," + extra + "}", encoding="ascii")
                self.compare_cli(path)

    def test_compare_bounds_reads_even_if_stat_underreports(self):
        path = self.root / "base.json"
        path.write_bytes(json.dumps(self.report).encode("ascii") + b" " * 100)
        real_read = os.read
        requests = []

        def read(fd, amount):
            requests.append(amount)
            return real_read(fd, min(11, amount))

        with mock.patch.object(matrix, "MAX_JSON_BYTES", 64, create=True), \
                mock.patch.object(os, "fstat", return_value=SimpleNamespace(st_size=0, st_mode=stat.S_IFREG)), \
                mock.patch.object(os, "read", read):
            self.compare_cli(path)
        self.assertEqual(requests, [65, 54, 43, 32, 21, 10])

    def test_compare_checks_the_open_file_and_closes_it(self):
        path = self.root / "base.json"
        path.write_bytes(json.dumps(self.report).encode("ascii"))
        with mock.patch.object(os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)), \
                mock.patch.object(os, "close", wraps=os.close) as close:
            self.compare_cli(path)
            close.assert_called_once()

    def test_worker_rejects_deep_duplicate_and_nonfinite_json(self):
        depth = sys.getrecursionlimit() + 10
        for raw in (b"[" * depth + b"]" * depth, b'[{"ns":1,"ns":2}]', b"[1e999]"):
            with self.subTest(prefix=raw[:16]), \
                    mock.patch.object(matrix.subprocess, "run", return_value=SimpleNamespace(stdout=raw)), \
                    self.assertRaises(ValueError):
                matrix._child([self.case], "python", 1, False)

    def test_nul_output_does_not_create_parent(self):
        parent = self.root / "new"
        with self.assertRaises(ValueError):
            matrix._write(parent / "bad\0", "data")
        self.assertFalse(parent.exists())

    def test_replacing_nonregular_output_is_refused(self):
        path = self.root / "base.json"
        path.write_bytes(b"prior")
        with mock.patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)), \
                self.assertRaises((OSError, ValueError)):
            matrix._write(path, "new")
        self.assertEqual(path.read_bytes(), b"prior")
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_successful_replace_relinquishes_the_temporary_name(self):
        path = self.root / "new.json"
        replace = os.replace
        created = []

        def reuse_name(src, dst):
            replace(src, dst)
            created.append(Path(src))
            created[0].write_bytes(b"another writer")

        with mock.patch.object(os, "replace", reuse_name):
            matrix._write(path, "new")
        self.assertEqual(created[0].read_bytes(), b"another writer")

    def test_runtime_restores_environment_if_import_path_was_removed(self):
        with mock.patch.dict(os.environ, RECURSION_NATIVE="auto"), mock.patch.object(sys, "path", []):
            with self.assertRaises(KeyboardInterrupt), matrix._runtime("python"):
                sys.path.pop(0)
                raise KeyboardInterrupt
            self.assertEqual(os.environ["RECURSION_NATIVE"], "auto")

    def test_other_thread_cannot_change_an_active_runtime(self):
        def invoke(mode, callback):
            with matrix._runtime(mode):
                callback()

        with mock.patch.dict(os.environ), mock.patch.object(sys, "path", sys.path.copy()):
            assert_serialized(self, matrix, "_RUNTIME_LOCK", lambda cb: invoke("python", cb),
                              lambda cb: invoke("native", cb))


if __name__ == "__main__":
    unittest.main()
