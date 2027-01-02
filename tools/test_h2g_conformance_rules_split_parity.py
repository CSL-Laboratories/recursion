"""``conformance/rules.py`` and the three files beside it are one module to every caller.

The rules are written in four files and loaded by path, more than once in one process. These checks hold the split to
what its callers rely on: every name is still a name of ``rules``, with the parameters it had; a name replaced on one
loaded copy is replaced for the code in the sibling files, on that copy and on no other; the copies share no state; and
the files stay small, plain and free of any import but the standard library's.
"""
import ast
import builtins
import copy
import dis
import importlib.util
import inspect
import itertools
import json
import pickle
import subprocess
import sys
import threading
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conformance import rules as packaged  # noqa: E402

FOLDER = ROOT / "conformance"
SIBLINGS = ("_rules_schema", "_rules_models", "_rules_log")
FILES = tuple(FOLDER / f"{stem}.py" for stem in ("rules", *SIBLINGS))
VECTOR = ROOT / "schemas/control/v1/vectors/approval.lifecycle/s02-a-plugin-effect-approved-on-the-command-line.json"
DIALECT = {"$schema": "https://json-schema.org/draft/2020-12/schema"}
OWNER = {"kind": "owner", "id": "u"}
MAX_LINES = 650
WORKERS = 8
_COPIES = itertools.count()

# Every function, and every method of a class, that was in the one file, with its parameters.
SIGNATURES = """
read_strict(text) | check_value(value, depth=0) | unnormalised(value) | normalised(value) | number_text(number) |
_raw_on_a_surface(point) | _escape(point) | _one_of(pairs) | _escape_found(found) | _string_text(text, display) |
text_of(value, display=False) | check_call(call) | call_of(tool, input_text, cwd) | call_in(effect) |
canonical_v0(value) | effect_bytes(digest_form, effect) | digest_of(source, effect) | _wrap(text, trust) |
_field_lines(fields) | approval_lines(source, effect) | approval_problems(record) | _count(want) | _number(want) |
_names(want) | _types(want) | _pattern(want) | published() | _pointer(tokens) |
_walk(name, schema, at, found, refs, same) | _target(schemas, found, base, ref) | _no_loop(same) |
_locations(schemas) | _supported(schemas) | _kind(value) | _same(one, other) | _fits(schemas, base, schema, value) |
fits(ref, value, schemas=None) | milliseconds(timestamp) | _plain(text) | transcript_fields(events) |
transcript_problems(events, lines) | _log_times(events, entity, entity_id, of_turn=None) |
task_of_run(view, events=(), pending_approval_ids=()) |
task_of_turn(session, turn_id, events=(), pending_approval_ids=()) | task_problems(wanted, task) |
start_intent_text(request, declared) | start_key_of(request, declared) | start_retry(stored, request, declared) |
cursor_answer(cursor, log, epoch) | gap_problem(event) | page_problems(params, page) |
transcript_page_problems(params, raw_page, page) | post_image_digest(post_image) | input_digest(tool_input) |
Refused.__init__(self, code) | DeliveryModel.__init__(self, item) | DeliveryModel.step(self, happening, facts=None) |
ApprovalModel.__init__(self, record, binding=None, receipts=None) |
ApprovalModel.call(self, principal, method, params, at) | ApprovalModel._open(self, principal, params, at) |
ApprovalModel._answer(self, principal, params, at) | ApprovalModel.change(self, effect=None, expires_at=None) |
ApprovalModel.consume(self, revision, digest, binding)
"""
SIGNATURES = [line.strip() for line in SIGNATURES.split("|")]
CLASSES = ("Refused", "DeliveryModel", "ApprovalModel")
CONSTANTS = """
MAX_INT MAX_DEPTH CJ_MAX_DEPTH CALL_MAX LINE_PIECE LINE_MAX LINES_MAX LINES_FORM DIGEST_FORMS _SHORT NOT_SHOWN_RAW
_QUOTE_AND_BACKSLASH _ESCAPED _ESCAPED_ON_A_SURFACE EFFECT_MEMBERS SCOPE_MEMBERS PUBLISHED _READ _READ_LOCATIONS _READING
_NOT_RULES _DIALECT _DOCUMENT_NAME _ONE_SCHEMA _SCHEMA_LIST _SCHEMA_MAP _SAME_VALUE _RULE_VALUE _INSTANT _STATE_FROM
_TEXT_FROM BINDING_KEYS HOW_OF TARGET_MEMBERS EFFECT_SHAPE BINDING_SHAPE INTENT_VERSION PROJECTION_DEFAULT
""".split()
MODULES = ("copy", "decimal", "datetime", "hashlib", "json", "re", "threading")
NAMES = {line.split("(")[0].split(".")[0] for line in SIGNATURES} | set(CONSTANTS)


def fresh(name=None):
    """A copy of the rules of its own, loaded by path as the callers load it: it is never put in ``sys.modules``."""
    name = name or f"h2g_rules_{next(_COPIES)}"
    spec = importlib.util.spec_from_file_location(name, FILES[0])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def signature(name, function):
    parameters = inspect.signature(function).parameters.values()
    return "%s(%s)" % (name, ", ".join(p.name + ("" if p.default is p.empty else f"={p.default!r}") for p in parameters))


def global_reads(code):
    """Every global name a code object reads, with those of the code objects inside it."""
    found = {step.argval for step in dis.get_instructions(code) if step.opname in ("LOAD_GLOBAL", "LOAD_NAME")}
    return found.union(*(global_reads(part) for part in code.co_consts if isinstance(part, types.CodeType)))


def approved():
    return copy.deepcopy(json.loads(VECTOR.read_text(encoding="utf-8"))["steps"][1]["record"])


class _File:
    def __init__(self, name):
        self.name = name

    def __lt__(self, other):
        return self.name < other.name

    def read_text(self, encoding=None):
        return json.dumps(DIALECT)


class _Folder:
    def glob(self, pattern):
        return [_File("only.v1.json")]


class HygieneTest(unittest.TestCase):
    def test_each_file_is_small_plain_and_imports_the_standard_library_alone(self):
        for path in FILES:
            with self.subTest(file=path.name):
                raw = path.read_bytes()
                if b"\r" in raw:  # core.autocrlf=true writes CRLF in the checkout: what is committed is still LF
                    told = subprocess.run(["git", "ls-files", "--eol", "--", str(path)], cwd=str(ROOT),
                                          capture_output=True, text=True, timeout=60).stdout
                    self.assertTrue(told.startswith("i/lf"), told or "a CR in a file git does not know")
                    raw = raw.replace(b"\r\n", b"\n")
                self.assertNotIn(b"\r", raw)
                self.assertNotIn(b"\t", raw)
                self.assertTrue(raw.isascii())
                self.assertTrue(raw.endswith(b"\n") and not raw.endswith(b"\n\n"))
                lines = raw.decode("ascii").split("\n")[:-1]
                self.assertLessEqual(len(lines), MAX_LINES)
                self.assertEqual([], [number for number, line in enumerate(lines, 1) if line != line.rstrip()])
                for node in ast.walk(ast.parse(raw)):
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        self.assertFalse(getattr(node, "level", 0), "a relative import")
                        named = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module]
                        self.assertLessEqual({name.split(".")[0] for name in named}, set(sys.stdlib_module_names))


class SurfaceTest(unittest.TestCase):
    def setUp(self):
        self.copies = {"packaged": packaged, "by path": fresh("isolated_rules")}

    def test_every_name_is_bound_with_the_parameters_it_had(self):
        for how, rules in self.copies.items():
            with self.subTest(loaded=how):
                self.assertEqual(set(), (NAMES | set(MODULES)) - set(vars(rules)))
                for line in SIGNATURES:
                    owner, _, method = line.split("(")[0].partition(".")
                    value = getattr(rules, owner)
                    self.assertEqual(rules.__name__, value.__module__, "named as this module's own")
                    self.assertEqual(line, signature(line.split("(")[0], getattr(value, method) if method else value))
                methods = {f"{name}.{key}" for name in CLASSES for key, value in vars(getattr(rules, name)).items()
                           if isinstance(value, types.FunctionType)}
                self.assertEqual(methods, {line.split("(")[0] for line in SIGNATURES if "." in line.split("(")[0]})

    def test_a_copy_loaded_by_path_leaves_nothing_in_sys_modules(self):
        fresh("isolated_rules")
        self.assertEqual([], [name for name in sys.modules if name.startswith("isolated_rules") or "_rules_" in name
                              and any(name.endswith(stem) for stem in SIBLINGS)])

    def test_a_model_of_the_packaged_rules_still_pickles(self):
        model = pickle.loads(pickle.dumps(packaged.ApprovalModel(approved())))
        self.assertIs(packaged.ApprovalModel, type(model))
        self.assertEqual(approved(), model.record)

    def test_every_refusal_is_the_loaded_copys_own(self):
        for how, rules in self.copies.items():
            record = approved()
            for code, refused in (("approval_mismatch", lambda: rules.ApprovalModel(record).consume(True, record["digest"], None)),
                                  ("happening", lambda: rules.DeliveryModel({"state": "queued"}).step("no such thing")),
                                  ("timestamp", lambda: rules.milliseconds("2026-02-31T00:00:00.000Z"))):
                with self.subTest(loaded=how, code=code), self.assertRaises(rules.Refused) as caught:
                    refused()
                self.assertIs(rules.Refused, type(caught.exception))
                self.assertEqual(code, caught.exception.code)
        self.assertIsNot(self.copies["packaged"].Refused, self.copies["by path"].Refused)


class SeamTest(unittest.TestCase):
    def test_sibling_code_reads_every_name_of_the_rules_through_the_loaded_copy(self):
        rules = fresh()
        for path in FILES[1:]:
            with self.subTest(file=path.name):
                tree = ast.parse(path.read_bytes())
                asked = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
                         and isinstance(node.value, ast.Name) and node.value.id == "rules"}
                self.assertTrue(asked)
                self.assertLessEqual(asked, NAMES)
                self.assertEqual(set(), asked - set(vars(rules)))
                imports = {alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names}
                inner = [part for part in compile(tree, path.name, "exec").co_consts if isinstance(part, types.CodeType)]
                reads = set().union(*map(global_reads, inner)) - set(dir(builtins))
                self.assertLessEqual(reads - {"rules", "__name__"}, imports, "a name read past the loaded copy")

    def test_a_name_replaced_on_one_copy_is_replaced_there_and_on_no_other(self):
        one, two = fresh(), fresh()
        before = two.PUBLISHED, two._locations
        one.PUBLISHED = _Folder()
        self.assertEqual({"only.v1.json": DIALECT}, one.published())
        self.assertEqual({}, two._READ)
        one._READ["late.v1.json"] = dict(DIALECT)
        self.assertEqual({"late.v1.json", "only.v1.json"}, set(one.published()))
        calls = []
        one._locations = lambda schemas: calls.append(sorted(schemas)) or {"found": set()}
        self.assertEqual([{"found": set()}] * 2, [one._supported(one._READ), one._supported(one._READ)])
        self.assertEqual([["late.v1.json", "only.v1.json"]], calls, "found once, and kept on this copy")
        self.assertEqual(({}, {}, before), (two._READ, two._READ_LOCATIONS, (two.PUBLISHED, two._locations)))
        self.assertIsNot(one._READING, two._READING)
        self.assertIn("approval.v1.json", two.published())
        self.assertNotIn("only.v1.json", two._supported(two._READ))

    def test_a_helper_replaced_on_one_copy_reaches_its_models_and_its_log_rules(self):
        one, two = fresh(), fresh()
        one.fits = lambda ref, value, schemas=None: False
        one.milliseconds = lambda timestamp: 7
        one.PROJECTION_DEFAULT = "raw"
        record, page = approved(), {"projection": "transcript"}
        with self.assertRaises(one.Refused) as caught:
            one.ApprovalModel(record).consume(record["revision"], record["digest"], None)
        self.assertEqual("record_invalid", caught.exception.code)
        self.assertEqual(["projection"], one.page_problems({"cursor": {}}, page))
        event = {"seq": 1, "time": "no moment", "type": "result", "source": "core", "trust": "trusted", "payload": {"detail": "x"}}
        self.assertEqual(0, one.transcript_fields([event])[0]["time_rel_ms"])
        self.assertEqual(["refused:timestamp"], two.transcript_problems([event], []))
        two.ApprovalModel(record).consume(record["revision"], record["digest"], None)


def battery(rules):
    """One answer of each kind the files give, the first read of the published schemas among them."""
    record, text = approved(), '{"b": [1.0, -0.0, 1e-7], "a": "x\\u202e\\u00e9"}'
    page = {"projection": "raw", "events": [{"type": "result", "session_id": "s", "seq": seq} for seq in (1, 3)],
            "cursor": {"session_id": "s", "seq": 3, "epoch": 1}, "epoch_advanced": False}
    value = rules.read_strict(text)
    model = rules.ApprovalModel(record)
    model.consume(record["revision"], record["digest"], None)
    return (rules.fits("approval.v1.json", record), rules.fits("approval.v1.json", dict(record, state="no")), value,
            rules.text_of(value, display=True), rules.canonical_v0({"b": [1, None], "a": "x"}),
            rules.milliseconds("2026-11-13T12:34:56.789Z"), rules.approval_problems(record),
            rules.approval_problems(dict(record, digest="0")), model.record["state"],
            rules.page_problems({"cursor": {"session_id": "s", "seq": 0, "epoch": 1}, "projection": "raw"}, page))


class ConcurrencyTest(unittest.TestCase):
    def test_eight_threads_on_one_new_copy_all_get_the_one_answer(self):
        wanted = battery(fresh())
        self.assertEqual((True, False, {"b": [1, 0, 1e-7], "a": "x\u202e\u00e9"}, '{"a":"x\\u202e\u00e9","b":[1,0,1e-7]}',
                          b'{"a":"x","b":[1,null]}', 1794573296789, [], ["digest"], "consumed", ["order"]), wanted)
        for _ in range(3):  # a new copy each time, so the first read of the schemas is raced each time
            rules, gate = fresh(), threading.Barrier(WORKERS)

            def work(_, rules=rules, gate=gate):
                gate.wait(30)
                return [battery(rules) for _ in range(5)]

            with ThreadPoolExecutor(WORKERS) as pool:
                answers = list(pool.map(work, range(WORKERS)))
            self.assertEqual([[wanted] * 5] * WORKERS, answers)


if __name__ == "__main__":
    unittest.main()
