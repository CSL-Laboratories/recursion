"""Offline checks for published schemas, indexed examples and wire values."""

import ast
import json
import math
import os
import posixpath
import re
import sys
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import unquote


ROOT = Path(__file__).absolute().parents[1]
CONTROL = ROOT / "schemas/control/v1"
PLUGIN = ROOT / "schemas/plugin/v1"
TABLE = CONTROL / "methods.table.v1.json"
DIALECT = "https://json-schema.org/draft/2020-12/schema"
# The good/bad corpus uses its directory name as the array key in each index.
CASES, = (p.parent.name for p in CONTROL.glob("*/index.json") if (p.parent / "good").is_dir())

sys.path.insert(0, str(ROOT))
try:
    from conformance import rules
finally:
    sys.path.pop(0)


def wire_parts():
    """Run the client's parser unchanged without importing its external validators."""
    path = ROOT / "conformance/wire_client.py"
    tree = ast.parse(path.read_bytes(), filename=str(path))
    scope = {"json": json, "math": math, "Path": Path, "Any": Any}
    body = []
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            if node.name in ("ConformanceError", "_check_json_syntax"):
                body.append(node)
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ("VECTOR_RULES", "SCHEMA_FOLDERS"):
                scope[name] = ast.literal_eval(node.value)
    exec(compile(ast.Module(body, type_ignores=[]), str(path), "exec"), scope)
    return scope


WIRE = wire_parts()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def finite(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"nonfinite number {token}")
    return value


def parse(raw):
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique_object,
                      parse_constant=finite, parse_float=finite)


def read(path):
    try:
        return parse(path.read_bytes())
    except ValueError as error:
        raise ValueError(f"{path.relative_to(ROOT)} - {error}") from error


def children(node):
    # Maps such as properties may have a member literally named "then".
    # Neither those maps nor values in const or enum are schemas.
    for keyword, value in node.items():
        if keyword in ("$defs", "definitions", "properties", "patternProperties", "dependentSchemas"):
            for name, child in value.items():
                token = name.replace("~", "~0").replace("/", "~1")
                yield f"/{keyword}/{token}", child
        elif keyword in ("allOf", "anyOf", "oneOf") or (
            keyword.endswith("Items") and isinstance(value, list)
        ):
            for index, child in enumerate(value):
                yield f"/{keyword}/{index}", child
        elif keyword in ("additionalProperties", "unevaluatedProperties", "propertyNames",
                         "items", "contains", "unevaluatedItems", "contentSchema",
                         "not", "if", "then", "else"):
            yield "/" + keyword, value


def positions(node, at=""):
    if not isinstance(node, (dict, bool)):
        raise ValueError(f"invalid schema at #{at}")
    yield at, node
    if isinstance(node, dict):
        for step, child in children(node):
            yield from positions(child, at + step)


def check_ref(locations, source, ref, at=""):
    # Look up only actual schema positions. A pointer to a data value is invalid.
    file, _, fragment = ref.partition("#")
    target = source
    if file:
        file = unquote(file, errors="strict")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(source), file))
    if unquote(fragment, errors="strict") not in locations.get(target, {}):
        raise ValueError(f"{source}#{at} - dangling reference {ref!r}")


def check_schemas(documents):
    locations = {}
    for name, doc in documents.items():
        if not isinstance(doc, dict) or doc.get("$schema") != DIALECT:
            raise ValueError(f"{name} - incorrect or missing $schema")
        locations[name] = dict(positions(doc))
    for name, nodes in locations.items():
        for pointer, node in nodes.items():
            if isinstance(node, bool):
                continue
            where = name + "#" + pointer
            if "$ref" in node:
                check_ref(locations, name, node["$ref"], pointer)
            if ("then" in node or "else" in node) and "if" not in node:
                raise ValueError(f"{where} - conditional without if")
            if node.get("additionalProperties") is False:
                # Only sibling properties and patterns admit names at this level.
                for field in node.get("required", []):
                    if field in node.get("properties", {}):
                        continue
                    if not any(re.search(p, field) for p in node.get("patternProperties", {})):
                        raise ValueError(f"{where} - undeclared required property {field!r}")
    return locations


def relative(path):
    return path.relative_to(ROOT).as_posix()


def documents():
    data = {CONTROL / CASES, PLUGIN / CASES, CONTROL / "vectors"}
    paths = set((ROOT / "eval/schema").glob("*.json"))
    paths.update(p for p in (ROOT / "schemas").rglob("*.json")
                 if p != TABLE and data.isdisjoint(p.parents))
    return {relative(path): read(path) for path in sorted(paths)}


def path_parts(name):
    if not isinstance(name, str) or "\\" in name or ":" in name or "\x00" in name:
        raise ValueError(f"invalid relative path {name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") or part.endswith((" ", ".")) for part in parts):
        raise ValueError(f"invalid relative path {name!r}")
    return parts


def files_under(root):
    def fail(error):
        raise error

    for folder, dirs, files in os.walk(root, onerror=fail):
        folder = Path(folder)
        for name in dirs + files:
            path = folder / name
            if path.is_symlink() or path.is_junction():
                raise ValueError(f"unexpected link {path}")
        for name in files:
            if folder.name == "__pycache__" and name.endswith(".pyc"):
                continue
            yield (folder / name).relative_to(root).as_posix()


class PublishedContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = documents()
        cls.locations = check_schemas(cls.docs)

    def test_schema_coverage(self):
        for folder, minimum in (
            ("schemas/control/v1", 13), ("schemas/plugin/v1", 6),
            ("schemas/control/v2", 6), ("schemas/settings/v1", 1),
            ("schemas/control-plane/v3", 3), ("eval/schema", 1),
        ):
            names = [name for name in self.docs if name.startswith(folder + "/")]
            self.assertGreaterEqual(len(names), minimum, folder)

    def check_index(self, index, key, column="file", helpers=()):
        rows = read(index)[key]
        self.assertIsInstance(rows, list)
        self.assertTrue(rows, index)
        listed = set()
        for row in rows:
            name = row[column]
            path_parts(name)
            self.assertNotIn(name, listed, index)
            listed.add(name)
        actual = set(files_under(index.parent)) - {index.name, *helpers}
        self.assertSetEqual(listed, actual, relative(index))
        return rows

    def test_published_indexes(self):
        folders = {ROOT / name for name in WIRE["SCHEMA_FOLDERS"]}
        self.assertEqual(folders, {CONTROL, PLUGIN})
        expected = {folder / CASES / "index.json" for folder in folders}
        expected.add(CONTROL / "vectors/index.json")
        self.assertEqual(set((ROOT / "schemas").rglob("index.json")), expected)
        for folder in sorted(folders):
            index = folder / CASES / "index.json"
            helpers = ("capture_today.py",) if folder == CONTROL else ()
            rows = self.check_index(index, CASES, helpers=helpers)
            paths = {row["file"] for row in rows}
            covered = {"good": set(), "bad": set()}
            for row in rows:
                with self.subTest(folder=relative(folder), file=row["file"]):
                    kind, group, filename = path_parts(row["file"])
                    self.assertTrue(filename.endswith(".json"))
                    schema = row["schema"]
                    target = schema.partition("#")[0]
                    self.assertEqual(target, group + ".json")
                    check_ref(self.locations, relative(folder / target), schema)
                    covered[kind].add(target)
                    sources = row.get("of", [])
                    self.assertIsInstance(sources, list)
                    for source in sources:
                        path_parts(source)
                        self.assertIn(source, paths)
                        self.assertTrue(source.startswith("good/event.v1/"))
            schemas = {Path(name).name for name in self.docs if (ROOT / name).parent == folder}
            for kind in covered:
                self.assertEqual(covered[kind], schemas, kind)

    def test_other_case_indexes(self):
        base = ROOT / "scripts/tests/v3"
        manifests = sorted(base.glob("*/" + CASES + "/manifest.json"))
        self.assertEqual({p.parents[1].name for p in manifests},
                         {"execution", "integrity", "planning"})
        for index in manifests:
            rows = self.check_index(index, CASES, "path")
            for row in rows:
                self.assertEqual(row["path"], row[CASES[:-1] + "_id"] + ".json")

        base = ROOT / "core/recursion_core/routes/engines" / CASES
        indexes = sorted(base.glob("*/index.json"))
        self.assertGreaterEqual(len(indexes), 2)
        self.assertEqual({p.parent for p in indexes}, {p.parent for p in base.glob("*/*.jsonl")})
        for index in indexes:
            helpers = ("README.md", "fake_opencode.py", "test_opencode_parser.py",
                       "test_opencode_replay.py") if index.parent.name == "opencode" else ()
            self.check_index(index, CASES, helpers=helpers)

    def test_methods_table_and_requests(self):
        table = read(TABLE)
        schema = self.docs[relative(CONTROL / "methods.v1.json")]
        self.assertTrue(rules.fits("methods.v1.json", table))
        self.assertEqual(table["table_version"], schema["x-version"])
        names = [row["name"] for row in table["methods"]]
        self.assertEqual(len(set(names)), len(names))
        definitions = schema["$defs"]
        self.assertCountEqual(names, definitions["method_name"]["enum"])
        for column, group in (("params", "params."), ("result", "answer.")):
            targets = {name for name in definitions if name.startswith(group)}
            self.assertEqual(targets, {group + name for name in names})
            for row in table["methods"]:
                self.assertEqual(row[column], "#/$defs/" + group + row["name"])

        ref = "methods.v1.json#/$defs/request"
        rows = read(CONTROL / CASES / "index.json")[CASES]
        requests = []
        for row in rows:
            if row["schema"] == ref and row["file"].startswith("good/"):
                path_parts(row["file"])
                request = read(CONTROL / CASES / row["file"])
                self.assertTrue(rules.fits(ref, request), row["file"])
                requests.append(request["method"])
        self.assertCountEqual(requests, names)

    def test_vectors_and_start_intents(self):
        root = CONTROL / "vectors"
        rows = self.check_index(root / "index.json", "vectors")
        self.assertEqual({row["rule"] for row in rows}, set(WIRE["VECTOR_RULES"]))
        outcomes = set()
        for row in rows:
            with self.subTest(file=row["file"]):
                rule, filename = path_parts(row["file"])
                self.assertEqual(rule, row["rule"])
                self.assertTrue(filename.endswith(".json"))
                if rule == "start.intent":
                    vector = read(root / row["file"])
                    self.check_intent(vector)
                    outcomes.add(vector["expect"].get("retry"))
        self.assertEqual(outcomes, {None, "retry", "client_key_reused"})

    def check_intent(self, vector):
        declared, request, expect = vector["declared"], vector["request"], vector["expect"]
        self.assertIsInstance(request, dict)
        self.assertIsInstance(expect, dict)
        if declared is not None:
            self.assertIsInstance(declared, list)
            self.assertTrue(all(isinstance(field, str) and field for field in declared))
            self.assertEqual(len(declared), len(set(declared)))
        self.assertIsInstance(request["prompt"], str)
        if "client_key" in request:
            self.assertIsInstance(request["client_key"], str)
        self.assertEqual("stored" in vector, "retry" in expect)
        key = rules.start_key_of(request, declared)
        self.assertEqual(key is None, "client_key" not in request)
        ref = "run.record.v1.json#/$defs/start_key"
        self.assertTrue(rules.fits(ref, expect["start_key"]))
        self.assertTrue(rules._same(key, expect["start_key"]))
        preimage = None
        if declared is not None and key is not None:
            preimage = rules.start_intent_text(request, declared)
        self.assertEqual(preimage, expect["preimage"])
        if "stored" in vector:
            stored = vector["stored"]
            self.assertIsInstance(stored, dict)
            self.assertTrue(rules.fits(ref, stored))
            self.assertEqual(stored["client_key"], request["client_key"])
            self.assertIn(expect["retry"], ("retry", "client_key_reused"))
            self.assertEqual(rules.start_retry(stored, request, declared), expect["retry"])


class ReaderContracts(unittest.TestCase):
    def test_index_paths_are_portable(self):
        self.assertEqual(path_parts("good/x/a.json"), ["good", "x", "a.json"])
        for path in ("../x", "x/../y", "x/./y", "x//y", "/x", "C:/x", r"x\..\y", "x/.. /y"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                path_parts(path)

    def test_relative_pointer_targets_a_schema(self):
        peer = {"$schema": DIALECT, "$defs": {"a/b~c": {"anyOf": [False, {"const": {}}]}}}
        ref = "peer.json#/$defs/a~1b~0c/anyOf/"
        source = {"$schema": DIALECT, "$ref": ref + "0"}
        docs = {"v1/peer.json": peer, "v1/source.json": source}
        check_schemas(docs)
        for invalid in ("2", "1/const", "01"):
            source["$ref"] = ref + invalid
            with self.subTest(ref=source["$ref"]), self.assertRaisesRegex(ValueError, "dangling"):
                check_schemas(docs)

    def test_strict_parsers(self):
        wire = WIRE["_check_json_syntax"]
        path = Path("sample.json")
        valid = b'{"a":[1.25,true,"1"]}'
        self.assertEqual(wire(path, valid), parse(valid))
        self.assertEqual(rules.read_strict(valid.decode("ascii")), parse(valid))
        for raw, code in (
            (b'{"a":1,"a":2}', "duplicate_key"),
            (br'[{"a":1,"\u0061":2}]', "duplicate_key"),
            (b'[NaN]', "not_a_number"),
            (b'[Infinity]', "not_a_number"),
            (b'[-Infinity]', "not_a_number"),
            (b'[1e400]', "integer_out_of_range"),
            (b'[-1e400]', "integer_out_of_range"),
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    parse(raw)
                with self.assertRaises(WIRE["ConformanceError"]):
                    wire(path, raw)
                with self.assertRaises(rules.Refused) as caught:
                    rules.read_strict(raw.decode("ascii"))
                self.assertEqual(caught.exception.code, code)

    def test_json_equality(self):
        for a, b, same in ((True, 1, False), (False, 0, False), (1, 1.0, True),
                           ("1", 1, False), ("true", True, False), ("0", 0.0, False)):
            for left, right in ((a, b), (b, a), ({"v": [a]}, {"v": [b]})):
                with self.subTest(left=left, right=right):
                    self.assertIs(rules._same(left, right), same)
                    for schema in ({"const": left}, {"enum": [left]}):
                        self.assertIs(rules.fits("one.json", right, {"one.json": schema}), same)

    def test_schema_checker_detects_damage(self):
        def check(body):
            raw = ('{"$schema":"' + DIALECT + '",' + body + '}').encode("ascii")
            check_schemas({"sample.json": parse(raw)})

        check('"properties":{"then":{},"else":{"const":{"then":1}}}')
        check('"additionalProperties":false,"required":["x"],"patternProperties":{"^x":{}}')
        for body, reason in (
            ('"items":{"$ref":"#/$defs/absent"}', "dangling reference"),
            ('"$ref":"missing.json"', "dangling reference"),
            ('"allOf":[{"then":{}}]', "conditional without if"),
            ('"$defs":{"nested":{"else":false}}', "conditional without if"),
            ('"properties":{"x":{},"x":{}}', "duplicate key"),
            ('"additionalProperties":false,"required":["x"]', "undeclared required"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, reason):
                check(body)


if __name__ == "__main__":
    unittest.main()
