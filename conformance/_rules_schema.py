"""The shape of a record: the reader of the published schemas behind ``fits``. Loaded by ``rules.py`` alone."""
from __future__ import annotations

import json
import re

rules = None    # the live names of the rules.py that loaded this file, which binds them here for that load alone

_NOT_RULES = ("$schema", "$id", "$defs", "title", "description", "x-version", "then", "else")
_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_DOCUMENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
# Keywords whose value is a schema, a list of schemas, or schemas by name: the schema locations below a schema.
_ONE_SCHEMA = ("not", "if", "then", "else", "items", "additionalProperties")
_SCHEMA_LIST = ("allOf", "anyOf", "oneOf")
_SCHEMA_MAP = ("$defs", "properties")
_SAME_VALUE = ("not", "if", "then", "else")    # with every list of schemas: read against the value the schema itself reads


def _count(want) -> bool:
    return type(want) is int and want >= 0


def _number(want) -> bool:
    return isinstance(want, (int, float)) and not isinstance(want, bool)


def _names(want) -> bool:
    return isinstance(want, list) and all(isinstance(name, str) for name in want) and len(set(want)) == len(want)


def _types(want) -> bool:
    kinds = ("null", "boolean", "integer", "number", "string", "array", "object")
    return want in kinds if isinstance(want, str) else (isinstance(want, list) and bool(want) and rules._names(want)
                                                        and all(kind in kinds for kind in want))


def _pattern(want) -> bool:
    try:
        return isinstance(want, str) and re.compile(want) is not None
    except re.error:
        return False


# The form of the value of every keyword that is a rule and does not hold schemas: a value of another form is not
# read as if it were one (a string where a list of names belongs would be read one character at a time).
_RULE_VALUE = {
    "type": _types, "enum": lambda want: isinstance(want, list), "const": lambda want: True,
    "minLength": _count, "maxLength": _count, "minItems": _count, "maxItems": _count, "pattern": _pattern,
    "x-instant": lambda want: isinstance(want, bool), "uniqueItems": lambda want: isinstance(want, bool),
    "minimum": _number, "maximum": _number, "exclusiveMinimum": _number, "required": _names,
    "dependentRequired": lambda want: isinstance(want, dict) and all(rules._names(others) for others in want.values()),
}


def published() -> dict:
    """The schemas of the published folder beside this file, by file name. Read once, and checked once by the
    first ``fits`` that reads them: they are not changed in place afterwards."""
    with rules._READING:
        if not rules._READ:
            read = {}
            for file in sorted(rules.PUBLISHED.glob("*.json")):
                schema = json.loads(file.read_text(encoding="utf-8"))
                if isinstance(schema, dict) and "$schema" in schema:
                    read[file.name] = schema
            rules._READ.update(read)                  # whole: a file that cannot be read leaves nothing half read
    return rules._READ


def _pointer(tokens) -> str:
    return "".join("/" + str(token).replace("~", "~0").replace("/", "~1") for token in tokens)


def _walk(name: str, schema, at: tuple, found: set, refs: list, same: dict) -> None:
    """Every schema location of one document, from the location ``at`` down: a location is recorded by its tokens
    and checked for the vocabulary this reader supports. Values of const and enum, the names of properties and
    of definitions, and instance data are not schema locations and are not walked. ``same`` gets, for each
    location, the locations read against the same value as it (its alternatives, its conditions, its $ref)."""
    where = f"{name}#{rules._pointer(at)}"
    if isinstance(schema, bool):
        found.add(at)
        return
    if not isinstance(schema, dict):
        raise ValueError(f"{where} is not a schema")
    found.add(at)
    edges = same.setdefault((name, at), [])
    for keyword, want in schema.items():
        if keyword in ("$id", "$schema") and at:
            raise ValueError(f"{where} carries {keyword} below the root of its document, which this reader does not support")
        if keyword in rules._SCHEMA_MAP:
            if not isinstance(want, dict):
                raise ValueError(f"{where}: {keyword} is not schemas by name")
            for key, part in want.items():
                rules._walk(name, part, at + (keyword, key), found, refs, same)
        elif keyword in rules._SCHEMA_LIST:
            if not isinstance(want, list) or not want:
                raise ValueError(f"{where}: {keyword} is not a list of schemas")
            for index, part in enumerate(want):
                edges.append((name, at + (keyword, index)))
                rules._walk(name, part, at + (keyword, index), found, refs, same)
        elif keyword in rules._ONE_SCHEMA:
            if keyword in rules._SAME_VALUE:
                edges.append((name, at + (keyword,)))
            rules._walk(name, want, at + (keyword,), found, refs, same)
        elif keyword == "$ref":
            if not isinstance(want, str):
                raise ValueError(f"{where}: $ref is not a string")
            refs.append((name, at, want))
        elif keyword in rules._RULE_VALUE:
            if not rules._RULE_VALUE[keyword](want):
                raise ValueError(f"{where}: the value of {keyword!r} is not of the form this reader reads")
        elif keyword not in rules._NOT_RULES:
            raise ValueError(f"the schema uses {keyword!r}, which this reader does not know")


def _target(schemas: dict, found: dict, base: str, ref: str) -> tuple:
    """Refuse (``ValueError``) a reference this reader would not resolve as the dialect does. Resolved: a bare
    document name of the set or none (the document itself), then nothing or a JSON Pointer that steps through
    objects only and ends at a schema location. Refused: any other URI (an absolute one, a path, another base),
    a fragment that is a name and not a pointer, a percent-encoded pointer, a pointer through an array or into
    a value that is not a schema, and a pointer to nothing."""
    document, _, pointer = ref.partition("#")
    document = document or base
    if document not in schemas:
        raise ValueError(f"the reference {ref!r} names no document of the set by its bare name")
    if "%" in pointer or (pointer and not pointer.startswith("/")):
        raise ValueError(f"the reference {ref!r} has a fragment that is not an unencoded JSON Pointer")
    node, tokens = schemas[document], ()
    for token in pointer.split("/")[1:]:
        if re.search("~(?![01])", token):
            raise ValueError(f"the reference {ref!r} has {token!r}, which is not a JSON Pointer token")
        if not isinstance(node, dict):
            raise ValueError(f"the reference {ref!r} points through an array or into a value, which this reader does not support")
        key = token.replace("~1", "/").replace("~0", "~")
        if key not in node:
            raise ValueError(f"the reference {ref!r} points to nothing")
        node, tokens = node[key], tokens + (key,)
    if tokens not in found[document]:
        raise ValueError(f"the reference {ref!r} points to a value that is not a schema")
    return document, tokens


def _no_loop(same: dict) -> None:
    """Refuse (``ValueError``) a schema that comes back to itself through references, alternatives or
    conditions without reading any deeper value: the dialect leaves that undefined, and read it would never end."""
    state: dict = {}
    for start in same:
        if start in state:
            continue
        state[start], path = "open", [(start, iter(same[start]))]
        while path:
            node, ahead = path[-1]
            for child in ahead:
                if state.get(child) == "open":
                    raise ValueError(f"{child[0]}#{rules._pointer(child[1])} comes back to itself on the same value")
                if child not in state:
                    state[child] = "open"
                    path.append((child, iter(same.get(child, ()))))
                    break
            else:
                state[node] = "done"
                path.pop()


def _locations(schemas: dict) -> dict:
    """Check the whole schema set before any instance is looked at, and return its schema locations by
    document; or raise ``ValueError``. Every document is checked, whether or not a reference reaches it."""
    if not isinstance(schemas, dict):
        raise ValueError("a schema set is schemas by document name")
    found: dict = {}
    refs: list = []
    same: dict = {}
    for name, document in schemas.items():
        if not isinstance(name, str) or not rules._DOCUMENT_NAME.match(name):
            raise ValueError(f"{name!r} is not a bare document name")
        if isinstance(document, dict):
            if document.get("$schema", rules._DIALECT) != rules._DIALECT:
                raise ValueError(f"{name}: this reader reads the dialect {rules._DIALECT} and no other")
            if document.get("$id", name) != name:
                raise ValueError(f"{name}: a root $id other than the document's own name moves the base its references resolve against")
        found[name] = set()
        rules._walk(name, document, (), found[name], refs, same)
    for name, at, ref in refs:
        same[(name, at)].append(rules._target(schemas, found, name, ref))
    rules._no_loop(same)
    return found


def _supported(schemas: dict) -> dict:
    """The schema locations of a checked set: the published set's are found once, any other set's every time."""
    if schemas is rules._READ and rules._READ:
        with rules._READING:
            if not rules._READ_LOCATIONS:
                rules._READ_LOCATIONS.update(rules._locations(rules._READ))
        return rules._READ_LOCATIONS
    return rules._locations(schemas)


def _kind(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "integer" if value.is_integer() else "number"    # as the dialect has it: 1.0 is an integer
    return {str: "string", list: "array", dict: "object"}.get(type(value), "none")


def _same(one, other) -> bool:
    """Equal as JSON values: true is not 1, and 1 is 1.0."""
    if isinstance(one, bool) or isinstance(other, bool):
        return isinstance(one, bool) and isinstance(other, bool) and one == other
    if isinstance(one, (int, float)) and isinstance(other, (int, float)):
        return one == other
    if type(one) is not type(other):
        return False
    if isinstance(one, list):
        return len(one) == len(other) and all(rules._same(a, b) for a, b in zip(one, other))
    if isinstance(one, dict):
        return one.keys() == other.keys() and all(rules._same(item, other[key]) for key, item in one.items())
    return one == other


def _fits(schemas: dict, base: str, schema, value) -> bool:
    if isinstance(schema, bool):
        return schema
    text, number = isinstance(value, str), isinstance(value, (int, float)) and not isinstance(value, bool)
    array, record = isinstance(value, list), isinstance(value, dict)
    for keyword, want in schema.items():
        if keyword in rules._NOT_RULES:
            continue
        if keyword == "$ref":
            name, _, pointer = want.partition("#")
            name, node = name or base, schemas[name or base]
            for part in pointer.split("/")[1:]:
                node = node[part.replace("~1", "/").replace("~0", "~")]
            ok = rules._fits(schemas, name, node, value)
        elif keyword == "type":
            wanted = want if isinstance(want, list) else [want]
            ok = rules._kind(value) in wanted or (number and "number" in wanted)
        elif keyword == "enum":
            ok = any(rules._same(value, item) for item in want)
        elif keyword == "const":
            ok = rules._same(value, want)
        elif keyword == "allOf":
            ok = all(rules._fits(schemas, base, part, value) for part in want)
        elif keyword == "anyOf":
            ok = any(rules._fits(schemas, base, part, value) for part in want)
        elif keyword == "oneOf":
            ok = sum(1 for part in want if rules._fits(schemas, base, part, value)) == 1
        elif keyword == "not":
            ok = not rules._fits(schemas, base, want, value)
        elif keyword == "if":
            ok = rules._fits(schemas, base, schema.get("then" if rules._fits(schemas, base, want, value) else "else", True), value)
        elif keyword == "minLength":
            ok = not text or len(value) >= want
        elif keyword == "maxLength":
            ok = not text or len(value) <= want
        elif keyword == "pattern":
            ok = not text or re.search(want, value) is not None
        elif keyword == "x-instant":
            ok = True
            if want and text:
                try:
                    rules.milliseconds(value)
                except rules.Refused:
                    ok = False
        elif keyword == "minimum":
            ok = not number or value >= want
        elif keyword == "maximum":
            ok = not number or value <= want
        elif keyword == "exclusiveMinimum":
            ok = not number or value > want
        elif keyword == "minItems":
            ok = not array or len(value) >= want
        elif keyword == "maxItems":
            ok = not array or len(value) <= want
        elif keyword == "uniqueItems":
            ok = not (want and array) or not any(rules._same(a, b) for i, a in enumerate(value) for b in value[:i])
        elif keyword == "items":
            ok = not array or all(rules._fits(schemas, base, want, item) for item in value)
        elif keyword == "required":
            ok = not record or all(name in value for name in want)
        elif keyword == "properties":
            ok = not record or all(rules._fits(schemas, base, part, value[name]) for name, part in want.items() if name in value)
        elif keyword == "additionalProperties":
            named = schema.get("properties", {})
            ok = not record or all(rules._fits(schemas, base, want, item) for name, item in value.items() if name not in named)
        elif keyword == "dependentRequired":
            ok = not record or all(other in value for name, others in want.items() if name in value for other in others)
        else:
            raise ValueError(f"the schema uses {keyword!r}, which this reader does not know")
        if not ok:
            return False
    return True


def fits(ref: str, value, schemas: dict | None = None) -> bool:
    """Whether ``value`` has the shape the published schema ``ref`` gives it (``"approval.v1.json"``, or a
    definition inside a file: ``"approval.v1.json#/$defs/binding"``), read with the standard library only.

    The functions above say what must AGREE inside a record. This says that the value is a record at all:
    every member it must have and none it must not, each of its type, in its list of values, of its length,
    and a timestamp that is a real instant. Complete validation is both. ``schemas`` is the published files
    by name; left out, they are read from the folder beside this file.

    The reader knows the keywords the published files use and refuses a schema that uses any other
    (``ValueError``): a rule it does not know is never passed over as if it were not there.

    Validate the supported schema vocabulary before evaluating an instance. An unsupported keyword anywhere in a
    schema location, including an unused definition, absent property, unselected conditional branch or
    short-circuited alternative, makes the schema unsupported and raises ValueError. Walk schema locations, not
    property names or arbitrary values in const, enum or instance data. Instance control flow must not decide
    whether a schema is supported. Before validating an instance, fits checks every schema position in its
    supplied schema set for supported vocabulary, including definitions, alternatives and both conditional
    branches.

    Every accepted reference is resolved with the correct resource base and JSON Pointer semantics. This reader
    either implements embedded resource identifiers and the reference forms it accepts, or rejects those schema
    programs with ValueError before instance validation. An ignored resource identifier, KeyError or TypeError is
    not a validation result.

    So, before it looks at ``value``, it checks every document of ``schemas`` whole (the published set once, when
    it is first read; a set handed to it at every call) and refuses (``ValueError``): a keyword it does not know,
    at any schema location; a keyword whose value is not of the form it reads (a string where a list of names
    belongs); ``$id`` or ``$schema`` below the root of a document, a root ``$id`` that is not the document's own
    name, and a ``$schema`` other than Draft 2020-12; and every reference it would not resolve as the dialect
    does: one that names a document other than by its bare name in the set, a fragment that is not an unencoded
    JSON Pointer, a pointer through an array, into a value that is not a schema, or to nothing. ``ref`` itself is
    held to the same. None of these forms occurs in the published files, and none may start to: the first
    ``fits`` of the published set would refuse it. A schema that comes back to itself through references,
    alternatives or conditions without reading a deeper value (``{"$ref": "#"}``) is refused as well: the
    dialect leaves it undefined, and reading it would never end.
    """
    schemas = rules.published() if schemas is None else schemas
    found = rules._supported(schemas)
    name, _, _ = ref.partition("#")
    rules._target(schemas, found, name, ref)
    return rules._fits(schemas, name, {"$ref": ref}, value)
