"""Regression tests for published fixture and vector verdicts."""
from __future__ import annotations

import importlib.util
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conformance import wire_client as client


class FixtureTests(unittest.TestCase):
    @staticmethod
    def read(text):
        with mock.patch.object(Path, "read_text", return_value=text):
            return client.read_json(Path("fixture.json"))

    def test_float_overflow_cannot_load_infinity(self):
        for literal in ("1e400", "-1e400", "NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal), self.assertRaises(client.ConformanceError):
                self.read('{"nested": [' + literal + "]}")
        self.assertEqual(client._exact(self.read("[1e-7, 1.0, -0.0]")), "[1e-07, 1.0, -0.0]")

    def test_decode_failures_use_the_file_error_channel(self):
        for raw in ("[" * 10000, '{"x":', '{"x": {"a": 1, "a": 2}}'):
            with self.subTest(size=len(raw)), self.assertRaisesRegex(client.ConformanceError, "fixture.json"):
                self.read(raw)

    def test_unreadable_fixture_does_not_expose_system_error_details(self):
        with mock.patch.object(Path, "read_text", side_effect=OSError("private diagnostic")):
            with self.assertRaisesRegex(client.ConformanceError, "fixture.json") as caught:
                client.read_json(Path("fixture.json"))
        self.assertNotIn("private diagnostic", str(caught.exception))

    def test_bad_fixture_must_fail_at_the_named_pointer(self):
        # A literal property "a/b" cannot prove a rule on b inside a.
        schema = {"properties": {"a/b": {"const": 1}, "a": {"properties": {"b": {"const": 1}}}}}
        schemas = mock.Mock()
        schemas.validator.return_value = client.Validator(schema)
        entry = {"schema": "x.json", "file": "bad/x.json", "expect": {"keyword": "const", "at": "/a/b"}}
        instance = {"a/b": 2, "a": {"b": 1}}
        self.assertIsNotNone(client.check_instance(schemas, entry, instance))
        entry["expect"]["at"] = "/a~1b"
        self.assertIsNone(client.check_instance(schemas, entry, instance))

    def test_schema_and_instance_pointers_escape_each_token_once(self):
        schema = {"properties": {"a~/b": {"items": {"const": 0}}}}
        schemas = mock.Mock(schemas={"x.json": schema})
        rule, = client.rules_of(schemas)
        self.assertEqual(rule.pointer, "/properties/a~0~1b/items")
        error, = client.leaf_errors(client.Validator(schema), {"a~/b": [1]})
        self.assertEqual(error[:2], ("const", "/a~0~1b/0"))


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schemas = client.SchemaSet(ROOT / "schemas" / "control" / "v1")

    def vector(self, rule, prefix):
        path, = (self.schemas.folder / "vectors" / rule).glob(prefix + "-*.json")
        vector = client.read_json(path)
        self.assertIsNone(client.judge_vector(self.schemas, rule, vector))
        return vector

    def test_lifecycle_answer_keeps_the_exact_bound_numbers(self):
        rule = "approval.lifecycle"
        vector = self.vector(rule, "s11")
        data = vector["steps"][0]["answer"]["approval"]["effect"]["input"]
        for field, value in (("count", True), ("count", 1.0), ("offset", -0.0)):
            with self.subTest(field=field, value=value):
                saved = data[field]
                data[field] = value
                try:
                    self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))
                finally:
                    data[field] = saved

    def test_start_intent_version_cannot_be_true(self):
        rule = "start.intent"
        vector = self.vector(rule, "i02")
        vector["expect"]["start_key"]["intent_version"] = True
        self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))

    def test_cursor_reply_flag_cannot_be_a_number(self):
        rule = "event.cursor"
        vector = self.vector(rule, "c01")
        vector["expect"]["epoch_advanced"] = 1
        self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))

    def test_cursor_facts_must_be_valid_log_positions(self):
        rule = "event.cursor"
        vector = self.vector(rule, "c01")
        for changes in ({"epoch": 2.5}, {"log": {"high_water": True}}, {"log": {"high_water": 0.5}}):
            with self.subTest(changes=changes):
                self.assertIsNotNone(client.judge_vector(self.schemas, rule, dict(vector, **changes)))

    def test_unknown_task_source_is_not_a_turn(self):
        rule = "task.derivation"
        vector = self.vector(rule, "t03")
        vector["source"] = "unknown"
        self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))

    def test_task_history_belongs_to_the_source_log(self):
        rule = "task.derivation"
        for prefix in ("t03", "r16"):
            with self.subTest(prefix=prefix):
                vector = self.vector(rule, prefix)
                vector["events"][-1]["session_id"] = "ses-other"
                self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))

    def test_transcript_requires_one_log_starting_at_the_first_position(self):
        rule = "transcript.projection"
        for change in ("other log", "missing first", "missing middle", "duplicate"):
            with self.subTest(change=change):
                vector = self.vector(rule, "g01")
                if change == "other log":
                    vector["events"][1]["session_id"] = "ses-other"
                else:
                    for field in ("events", "lines"):
                        rows = vector[field]
                        if change == "missing middle":
                            del rows[1]
                        elif change == "missing first":
                            for row in rows:
                                row["seq"] += 1
                        else:
                            rows[1]["seq"] = rows[0]["seq"]
                self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))

    def test_refusal_is_an_exchange_but_cannot_be_a_page(self):
        rule = "event.page"
        vector = self.vector(rule, "g01")
        vector["page"] = {"code": "request_invalid", "detail": "cursor_ahead"}
        exchange = {"method": vector["method"], "params": vector["params"], "answer": vector["page"]}
        self.schemas.validator("methods.v1.json#/$defs/exchange").validate(exchange)
        self.assertIsNotNone(client.judge_vector(self.schemas, rule, vector))


class MaterializerTests(unittest.TestCase):
    def test_failed_write_does_not_truncate_published_schema(self):
        for lane in ("execution", "integrity"):
            with self.subTest(lane=lane):
                self.check_publication(lane)

    def check_publication(self, lane):
        source = ROOT / "schemas" / "control-plane" / "v3" / lane / "materialize.py"
        spec = importlib.util.spec_from_file_location("materialize_" + lane, source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        target = module.OUTPUT
        rendered = target.read_bytes()
        files = {target: b"previous schema\n"}

        # Exercise the real CLI write path without writing into the checkout.
        class Writer(io.BytesIO):
            def write(self, data):
                if interrupted:
                    super().write(data[:16])
                    raise OSError("disk full")
                return super().write(data)

            def close(self):
                if not self.closed:
                    files[self.path] = self.getvalue()
                super().close()

        def open_file(path, mode, *args, **kwargs):
            self.assertEqual(path.parent, target.parent)
            if "x" in mode and path in files:
                raise FileExistsError
            files[path] = b""
            writer = Writer()
            writer.path = path
            return writer

        def replace_file(path, destination):
            files[destination] = files.pop(path)
            return destination

        with (
            mock.patch.object(Path, "open", open_file),
            mock.patch.object(Path, "replace", replace_file),
            mock.patch.object(Path, "unlink", lambda path, **kw: files.pop(path)),
            redirect_stdout(io.StringIO()),
        ):
            interrupted = True
            with self.assertRaisesRegex(OSError, "disk full"):
                module.main(["--write"])
            self.assertEqual(files, {target: b"previous schema\n"})
            interrupted = False
            self.assertEqual(module.main(["--write"]), 0)
            self.assertEqual(files, {target: rendered})


if __name__ == "__main__":
    unittest.main()
