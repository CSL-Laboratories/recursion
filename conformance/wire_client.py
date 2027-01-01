#!/usr/bin/env python3
"""Check published schemas, fixtures and vectors. Run unittest discover -s conformance for full checks."""
from __future__ import annotations

import copy
import json
import math
import os
import re
import stat
import sys
import threading
from contextlib import contextmanager
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterator

from jsonschema import Draft202012Validator, validators
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import rules  # noqa: E402  beside this file: the rules a schema cannot state (standard library only)

REPO = HERE.parent
SCHEMA_FOLDERS = ("schemas/control/v1", "schemas/plugin/v1")
DIALECT = "https://json-schema.org/draft/2020-12/schema"
MIN_GOOD = MIN_BAD = 3
MAX_JSON_BYTES = 16 * 1024 * 1024
_RULE_LOCK = threading.RLock()
_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
_POSIX_DIR_FD = os.name != "nt" and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and os.open in getattr(os, "supports_dir_fd", ())
_WIN_FINAL = None
if os.name == "nt" and hasattr(sys, "getwindowsversion"):
    import ctypes as _ctypes
    import msvcrt as _msvcrt
    _WIN_FINAL = _ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    _WIN_FINAL.argtypes = [_ctypes.c_void_p, _ctypes.c_wchar_p, _ctypes.c_uint32, _ctypes.c_uint32]
    _WIN_FINAL.restype = _ctypes.c_uint32


class ConformanceError(Exception):
    """The published files themselves are inconsistent (not a fixture verdict)."""


def _instant(validator, flag, instance, schema):
    """``"x-instant": true`` on a string schema: the text must be a real UTC calendar instant."""
    if flag and isinstance(instance, str):
        try:
            rules.milliseconds(instance)
        except rules.Refused:
            yield ValidationError(f"{instance!r} is not a real UTC calendar instant")


_PATTERNS: dict[str, re.Pattern] = {}
_PATTERN_LOCK = threading.Lock()

def _pattern(validator, patrn, instance, schema):
    if validator.is_type(instance, "string"):
        if (rx := _PATTERNS.get(patrn)) is None:
            rx = re.compile(patrn)
            with _PATTERN_LOCK:
                if len(_PATTERNS) < 1024:
                    _PATTERNS[patrn] = rx
        if not rx.search(instance):
            yield ValidationError(f"{instance!r} does not match {patrn!r}")

Validator = validators.validates("draft2020-12+x-instant")(validators.extend(Draft202012Validator, {"x-instant": _instant, "pattern": _pattern}))

class _CachedResolver:
    __slots__ = ("_inner", "_base_uri", "_prev", "_cache", "_lock", "_registry")
    def __init__(self, inner, cache: dict, lock: threading.RLock, registry: Any = None) -> None:
        self._inner, self._base_uri, self._cache, self._lock = inner, inner._base_uri, cache, lock
        self._registry = getattr(inner, "_registry", None) if registry is None else registry
        prev = getattr(inner, "_previous", None)
        self._prev = tuple(prev) if prev is not None and getattr(inner, "_registry", None) is self._registry else None
    def lookup(self, ref: str):
        if self._prev is None or not isinstance(ref, str) or ("#" in ref and "#/" not in ref and not ref.endswith("#")):
            return self._inner.lookup(ref)
        if (hit := self._cache.get(key := (self._base_uri, ref, self._prev))) is None:
            with self._lock:
                if (hit := self._cache.get(key)) is None:
                    res = self._inner.lookup(ref)
                    hit = res.__class__(contents=res.contents,
                                        resolver=_CachedResolver(res.resolver, self._cache, self._lock, self._registry))
                    if len(self._cache) < 4096:
                        self._cache[key] = hit
        return hit
    def in_subresource(self, subresource):
        nxt = self._inner.in_subresource(subresource)
        return self if nxt is self._inner else _CachedResolver(nxt, self._cache, self._lock, self._registry)
    def __getattr__(self, name: str): return getattr(self._inner, name)

class _LockedValidator:
    """Synchronizes validation with ``Rule.taken_away`` on the owning ``SchemaSet``."""
    __slots__ = ("_inner", "_lock")
    def __init__(self, inner: Draft202012Validator, lock: threading.RLock) -> None:
        self._inner, self._lock = inner, lock
    def iter_errors(self, instance: Any, *args: Any, **kwargs: Any):
        with self._lock:
            return iter(list(self._inner.iter_errors(instance, *args, **kwargs)))
    def is_valid(self, instance: Any, *args: Any, **kwargs: Any) -> bool:
        with self._lock: return self._inner.is_valid(instance, *args, **kwargs)
    def validate(self, instance: Any, *args: Any, **kwargs: Any) -> None:
        with self._lock: return self._inner.validate(instance, *args, **kwargs)
    def descend(self, *args: Any, **kwargs: Any):
        with self._lock: return iter(list(self._inner.descend(*args, **kwargs)))
    def evolve(self, **changes: Any) -> _LockedValidator:
        with self._lock: return _LockedValidator(self._inner.evolve(**changes), self._lock)
    def __getattr__(self, name: str) -> Any: return getattr(self._inner, name)

def _stat_is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or (_MOUNT_POINT is not None and getattr(st, "st_reparse_tag", 0) == _MOUNT_POINT)

def _is_link(path: Path) -> bool:
    try:
        return _stat_is_link(os.lstat(path))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError) as exc:
        raise ConformanceError(f"{path}: cannot inspect path ({type(exc).__name__})") from None

def _win_strip(text: str) -> str:
    return "\\\\" + text[8:] if text[:8].upper() == "\\\\?\\UNC\\" else (text[4:] if text.startswith("\\\\?\\") else text)

def _rel_under(target: Path, root: Path, *, checked: set[Path] | None = None) -> Path:
    if checked is None or root not in checked:
        if _is_link(root): raise ConformanceError(f"{root}: symlink or junction is not allowed")
        if checked is not None: checked.add(root)
    if any(part != ".." and part.endswith((".", " ")) for part in target.parts):
        raise ConformanceError(f"{target}: invalid relative path")
    try:
        rel = target.relative_to(root)
    except ValueError:
        try:
            clean = (lambda p: Path(_win_strip(str(p)))) if _WIN_FINAL is not None else (lambda p: p)
            # Resolve only ancestors above the boundary. Resolving the leaf
            # here would silently erase a symlink inside the schema folder.
            rr, tn = clean(root.resolve()), clean(target.absolute())
            parent = next(p for p in tn.parents if Path(p.name) == Path(rr.name)
                          and clean(p.resolve()) == rr and not _is_link(p))
            rel = tn.relative_to(parent)
        except (OSError, RuntimeError, ValueError, StopIteration):
            raise ConformanceError(f"{target}: path escapes {root}") from None
    if any(part == ".." or ":" in part or "\0" in part for part in rel.parts):
        raise ConformanceError(f"{target}: invalid relative path")
    return rel

def _check_under(target: Path, root: Path, *, checked: set[Path] | None = None) -> Path:
    rel = _rel_under(target, root, checked=checked)
    cur, last = root, len(rel.parts) - 1
    for idx, part in enumerate(rel.parts):
        cur = cur / part
        if idx == last or checked is None or cur not in checked:
            if _is_link(cur): raise ConformanceError(f"{target}: symlink or junction is not allowed")
            if checked is not None and idx < last: checked.add(cur)
    return cur

def _safe_rel(base: Path, rel: str, *, root: Path | None = None, checked: set[Path] | None = None) -> Path:
    if (not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel or rel.startswith("/") or rel.endswith("/")
            or PurePosixPath(rel).anchor or PureWindowsPath(rel).drive or PureWindowsPath(rel).anchor):
        raise ConformanceError(f"{rel!r}: invalid relative path")
    parts = rel.split("/")
    if any(part in ("", ".", "..") or ":" in part or part.endswith((".", " ")) for part in parts):
        raise ConformanceError(f"{rel!r}: invalid relative path")
    return _check_under(base.joinpath(*parts), root or base, checked=checked)

def _win_final_path(fd: int) -> str:
    handle, buf = _msvcrt.get_osfhandle(fd), _ctypes.create_unicode_buffer(512)
    if (written := _WIN_FINAL(handle, buf, 512, 0)) >= 512:
        buf = _ctypes.create_unicode_buffer(written)
        written = _WIN_FINAL(handle, buf, written, 0)
    if not written or written >= len(buf):
        raise OSError(_ctypes.get_last_error(), "GetFinalPathNameByHandleW failed")
    return _win_strip(buf.value)

def _open_contained(root: Path, rel: Path, flags: int) -> int:
    dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    dfd = os.open(root, dflags)
    try:
        for part in rel.parts[:-1]:
            old, dfd = dfd, os.open(part, dflags, dir_fd=dfd)
            os.close(old)
        fd = os.open(rel.parts[-1], flags, dir_fd=dfd)
    except BaseException:
        os.close(dfd)
        raise
    try: os.close(dfd)
    except BaseException:
        os.close(fd)
        raise
    return fd

def _check_json_syntax(path: Path, raw: bytes | bytearray) -> Any:
    def no_duplicates(pairs):
        seen = {}
        for k, v in pairs:
            if k in seen: raise ConformanceError(f"{path}: duplicate key {k!r}")
            seen[k] = v
        return seen
    def finite_float(tok):
        if not math.isfinite(val := float(tok)): raise ConformanceError(f"{path}: number outside the finite range")
        return val
    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates,
                      parse_constant=lambda n: (_ for _ in ()).throw(ConformanceError(f"{path}: {n} is not JSON")),
                      parse_float=finite_float)

def _is_stdlib_read_text(fn: Any) -> bool:
    return (type(fn) is type(_is_link) and not hasattr(fn, "__wrapped__") and getattr(fn, "__qualname__", None) == "Path.read_text"
            and {getattr(fn, "__module__", None), fn.__globals__.get("__name__")} <= {"pathlib", "pathlib._local"})

def read_json(path: Path, *, root: Path | None = None, max_bytes: int = MAX_JSON_BYTES) -> Any:
    try:
        path = path if issubclass(type(path), Path) else Path(path)
        root_path = Path(root) if root is not None else None
    except (TypeError, ValueError):
        raise ConformanceError("invalid JSON path") from None
    if type(max_bytes) is not int or max_bytes <= 0: raise ConformanceError(f"{path}: invalid max_bytes")
    if root_path is not None:
        rel = _rel_under(path, root_path)
        if not rel.parts: raise ConformanceError(f"{path}: not a regular file")
        path = root_path.joinpath(*rel.parts) if (_POSIX_DIR_FD or _WIN_FINAL is not None) else _check_under(path, root_path)
    elif _is_link(path): raise ConformanceError(f"{path}: symlink or junction is not allowed")
    try:
        if root_path is None and not (_is_stdlib_read_text(Path.read_text) and _is_stdlib_read_text(getattr(type(path), "read_text", None))):
            text = path.read_text(encoding="utf-8")
            if not isinstance(text, str): raise ConformanceError(f"{path}: cannot read JSON (TypeError)")
            if len(text) > max_bytes or len(raw := text.encode("utf-8")) > max_bytes: raise ConformanceError(f"{path}: JSON exceeds {max_bytes} bytes")
            return _check_json_syntax(path, raw)
        norm = lambda p: os.path.normcase(os.path.normpath(_win_strip(p)))
        expected_base = norm(os.path.realpath(root_path if root_path is not None else path.parent)) if _WIN_FINAL is not None else None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = _open_contained(root_path, rel, flags) if (root_path is not None and _POSIX_DIR_FD) else os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode): raise ConformanceError(f"{path}: not a regular file")
            if _WIN_FINAL is not None:
                final = norm(_win_final_path(fd))
                if root_path is not None:
                    expected = norm(os.path.join(expected_base, *rel.parts))
                    if final != expected or os.path.commonpath([expected_base, final]) != expected_base:
                        raise ConformanceError(f"{path}: path changed or escaped {root_path}")
                elif final != norm(os.path.join(expected_base, path.name)):
                    raise ConformanceError(f"{path}: symlink or junction is not allowed")
                lst = os.lstat(path)
                if _stat_is_link(lst) or not os.path.samestat(st, lst): raise ConformanceError(f"{path}: file changed during open")
            if st.st_size > max_bytes: raise ConformanceError(f"{path}: JSON exceeds {max_bytes} bytes")
            raw = bytearray()
            while chunk := os.read(fd, min(65536, max_bytes - len(raw) + 1)):
                raw.extend(chunk)
                if len(raw) > max_bytes: raise ConformanceError(f"{path}: JSON exceeds {max_bytes} bytes")
        finally: os.close(fd)
        return _check_json_syntax(path, raw)
    except RecursionError: raise ConformanceError(f"{path}: JSON nesting too deep") from None
    except OSError as exc: raise ConformanceError(f"{path}: cannot read JSON ({type(exc).__name__})") from None
    except ValueError as exc: raise ConformanceError(f"{path}: {exc}") from None


class SchemaSet:
    def __init__(self, folder: Path, *, _schemas: dict[str, dict] | None = None) -> None:
        self.folder, self._lock, self._validators, self._ref_cache = Path(folder), threading.RLock(), {}, {}
        if _schemas is None:
            if _is_link(self.folder): raise ConformanceError(f"{self.folder}: symlink or junction is not allowed")
            self.schemas: dict[str, dict] = {}
            try: paths = sorted(p for p in self.folder.iterdir() if p.match("*.json"))
            except OSError as exc: raise ConformanceError(f"{self.folder}: cannot list schemas") from exc
            for path in paths:
                schema = read_json(path, root=self.folder)
                if not isinstance(schema, dict) or "$schema" not in schema: continue
                if schema.get("$schema") != DIALECT:
                    raise ConformanceError(f"{path}: $schema must be {DIALECT}")
                if schema.get("$id") != path.name:
                    raise ConformanceError(f"{path}: $id must be the file name")
                try:
                    Draft202012Validator.check_schema(schema)
                except RecursionError: raise ConformanceError(f"{path}: schema nesting too deep") from None
                except SchemaError as exc:
                    raise ConformanceError(f"{path}: not a valid schema: {exc.message}") from None
                self.schemas[path.name] = schema
        else:
            self.schemas = copy.deepcopy(_schemas)
        self.registry = Registry().with_resources(
            (name, Resource(contents=schema, specification=DRAFT202012)) for name, schema in self.schemas.items()
        ).crawl()
    def _clone(self) -> SchemaSet:
        with self._lock:
            return SchemaSet(self.folder, _schemas=self.schemas)
    def resolve(self, ref: str, base: str = "") -> Any:
        """The schema a ``$ref`` names, or raise ``ConformanceError``."""
        with self._lock:
            try:
                return self.registry.resolver(base_uri=base).lookup(ref).contents
            except Exception as exc:  # noqa: BLE001 - every resolution failure is the same finding
                raise ConformanceError(f"unresolved $ref {ref!r} (from {base or 'the index'}): {type(exc).__name__}") from None
    def validator(self, ref: str) -> Any:
        if not isinstance(ref, str):
            raise ConformanceError(f"unresolved $ref {ref!r} (from the index): TypeError")
        with self._lock:
            if (cached := self._validators.get(ref)) is None:
                self.resolve(ref)
                inner = Validator({"$schema": DIALECT, "$ref": ref}, registry=self.registry)
                if (resolver := getattr(inner, "_resolver", None)) is not None and hasattr(resolver, "_base_uri"):
                    inner = inner.evolve(_resolver=_CachedResolver(resolver, self._ref_cache, self._lock))
                cached = self._validators[ref] = _LockedValidator(inner, self._lock)
            return cached
    def refs(self) -> Iterator[tuple[str, str]]:
        """Every ``(file, $ref)`` written anywhere in the folder's schemas."""
        with self._lock:
            return iter([(name, node["$ref"]) for name, schema in self.schemas.items()
                         for node in _walk_dicts(schema, lambda d: isinstance(d.get("$ref"), str))])

def location_of(error) -> str:
    """Where in the fixture an error is, as a JSON Pointer ('' for the whole value)."""
    return rules._pointer(error.absolute_path)

def error_objects(validator: Draft202012Validator, instance: Any) -> list:
    """Every error the validator reports, including those inside anyOf and oneOf."""
    found = []
    for error in validator.iter_errors(instance):
        stack = [error]
        while stack:
            found.append(current := stack.pop())
            stack.extend(reversed(current.context or ()))
    return found

def leaf_errors(validator: Draft202012Validator, instance: Any) -> list[tuple[str, str, str]]:
    """Every error as ``(keyword, instance location, message)``, including those inside anyOf and oneOf."""
    return [(str(error.validator), location_of(error), error.message) for error in error_objects(validator, instance)]

SWEPT = ("additionalProperties", "required", "enum", "const")
DATA_FILES = {"methods.table.v1.json": "methods.v1.json"}

class Rule:
    """One rule a schema states, which can be taken away to see whether any fixture notices."""
    def __init__(self, kind: str, file: str, pointer: str, node: dict, name: str | None = None,
                 *, lock: threading.RLock | None = None) -> None:
        self.kind, self.file, self.pointer, self.node, self.name = kind, file, pointer, node, name
        self._lock = lock if lock is not None else _RULE_LOCK
    @property
    def key(self) -> tuple:
        return (self.kind, id(self.node), self.name)
    def __str__(self) -> str:
        return f"{self.file}#{self.pointer or '/'}: " + (f"required '{self.name}'" if self.kind == "required" else self.kind)
    @contextmanager
    def taken_away(self) -> Iterator[None]:
        """The rule is gone from the loaded schema inside the ``with`` block and back afterwards."""
        with self._lock:
            saved = self.node[self.kind]
            try:
                if self.kind == "additionalProperties": self.node[self.kind] = True
                elif self.kind == "required": self.node[self.kind] = [name for name in saved if name != self.name]
                else: del self.node[self.kind]
                yield
            finally:
                self.node[self.kind] = saved

def rules_of(schemas: SchemaSet) -> list[Rule]:
    """Every rule of the four swept kinds, in every schema of the folder."""
    found, lock = [], schemas._lock
    def walk(schema, file, pointer):
        if not isinstance(schema, dict):
            return
        if schema.get("additionalProperties") is False:
            found.append(Rule("additionalProperties", file, pointer, schema, lock=lock))
        if isinstance(schema.get("required"), list):
            found.extend(Rule("required", file, pointer, schema, name, lock=lock) for name in schema["required"])
        found.extend(Rule(kw, file, pointer, schema, lock=lock) for kw in ("enum", "const") if kw in schema)
        for key in ("properties", "$defs", "patternProperties", "dependentSchemas"):
            for name, sub in (schema.get(key) or {}).items():
                walk(sub, file, pointer + rules._pointer((key, name)))
        for key in ("items", "additionalProperties", "propertyNames", "contains", "then", "else"):
            walk(schema.get(key), file, f"{pointer}/{key}")
        for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
            for i, sub in enumerate(schema.get(key) or ()):
                walk(sub, file, f"{pointer}/{key}/{i}")
    with lock:
        for file, schema in sorted(schemas.schemas.items()):
            walk(schema, file, "")
    return found

def rules_broken_by(schemas: SchemaSet, ref: str, instance: Any, rules: dict) -> list[tuple]:
    """Which of ``rules`` (by key) refuse ``instance``, each with the place in the instance where it does."""
    broken = []
    for error in error_objects(schemas.validator(ref), instance):
        if (kind := str(error.validator)) not in SWEPT:
            continue
        names = [n for n in error.validator_value if n not in error.instance] if (
            kind == "required" and isinstance(error.instance, dict)) else [None]
        broken.extend(((kind, id(error.schema), n), location_of(error))
                      for n in names if (kind, id(error.schema), n) in rules)
    return broken

def proofs_of(schemas: SchemaSet, rules: list[Rule]) -> dict:
    """For each rule (by key), the bad fixtures it refuses with the very error the fixture names."""
    by_key, found, fixtures_root, checked = {rule.key: rule for rule in rules}, {}, schemas.folder / "fixtures", set()
    for entry in load_index(schemas.folder):
        if not entry["file"].startswith("bad/") or entry["expect"]["keyword"] not in SWEPT:
            continue
        instance = read_json(_safe_rel(fixtures_root, entry["file"], root=schemas.folder, checked=checked), root=schemas.folder)
        for key, location in rules_broken_by(schemas, entry["schema"], instance, by_key):
            if key[0] == entry["expect"]["keyword"] and location == entry["expect"]["at"]:
                proofs = found.setdefault(key, [])
                if not any(entry is listed for listed, _ in proofs):
                    proofs.append((entry, instance))
    return found

def _data_file_notices_on(schemas: SchemaSet, rule: Rule) -> bool:
    for data_name, schema_name in DATA_FILES.items():
        path = schemas.folder / data_name
        if rule.file != schema_name or rule.pointer: continue
        if _is_link(path): raise ConformanceError(f"{path}: symlink or junction is not allowed")
        if not path.is_file(): continue
        spoiled = read_json(path, root=schemas.folder)
        if not isinstance(spoiled, dict):
            raise ConformanceError(f"{path}: data file must be a JSON object")
        if rule.kind == "additionalProperties":
            spoiled["x-nobody-defined-this"] = True
        elif rule.kind == "required" and rule.name in spoiled:
            del spoiled[rule.name]
        else:
            continue
        refused = lambda: any(k == rule.kind and loc == "" for k, loc, _ in leaf_errors(schemas.validator(schema_name), spoiled))
        if refused():
            with rule.taken_away():
                if not refused():
                    return True
    return False

def data_file_notices(schemas: SchemaSet, rule: Rule) -> bool:
    """Whether a data file of the folder proves a rule at the root of the schema that describes it."""
    if rule.pointer or rule.file not in DATA_FILES.values(): return False
    isolated = schemas._clone()
    node = isolated.schemas.get(rule.file)
    return isinstance(node, dict) and rule.kind in node and _data_file_notices_on(
        isolated, Rule(rule.kind, rule.file, rule.pointer, node, rule.name, lock=isolated._lock))

def unproved_rules(schemas: SchemaSet) -> list[Rule]:
    """The rules that can be taken away, one at a time, without any bad fixture noticing."""
    with schemas._lock:
        orig_rules, isolated = rules_of(schemas), schemas._clone()
    cloned_rules = rules_of(isolated)
    proofs, unproved = proofs_of(isolated, cloned_rules), []
    for orig_rule, rule in zip(orig_rules, cloned_rules):
        with rule.taken_away():
            noticed = any(check_instance(isolated, entry, instance) is not None
                          for entry, instance in proofs.get(rule.key, ()))
        if not noticed and not _data_file_notices_on(isolated, rule):
            unproved.append(orig_rule)
    return unproved

def _entries(folder: Path, name: str) -> list[dict]:
    root, checked, seen = folder / name, set(), set()
    path = root / "index.json"
    _check_under(path, folder)
    if name == "vectors":
        try: path.lstat()
        except FileNotFoundError: return []
        except OSError as exc: raise ConformanceError(f"{path}: cannot inspect index") from exc
    index = read_json(path, root=folder)
    entries = index.get(name) if isinstance(index, dict) else None
    if not isinstance(entries, list): raise ConformanceError(f"{path}: no '{name}' list")
    for entry in entries:
        if not isinstance(entry, dict): raise ConformanceError(f"{path}: invalid entry")
        file = entry.get("file")
        _safe_rel(root, file, root=folder, checked=checked)
        if file in seen: raise ConformanceError(f"{path}: duplicate file {file!r}")
        seen.add(file)
    return entries

def load_index(folder: Path) -> list[dict]:
    folder, checked = Path(folder), set()
    fixtures_root = folder / "fixtures"
    entries = _entries(folder, "fixtures")
    for entry in entries:
        if not isinstance(entry.get("schema"), str) or not entry["schema"]:
            raise ConformanceError(f"{folder}/fixtures/index.json: an entry needs 'file' and 'schema'")
        if "/" not in entry["file"]: raise ConformanceError(f"{entry['file']}: fixtures live under good/ or bad/")
        if "of" in entry:
            if not isinstance(entry["of"], list):
                raise ConformanceError(f"{entry['file']}: 'of' must be a list of fixture paths")
            for ref_file in entry["of"]:
                _safe_rel(fixtures_root, ref_file, root=folder, checked=checked)
        kind = entry["file"].split("/", 1)[0]
        if kind == "good":
            if not isinstance(entry.get("shows"), str) or not entry["shows"]:
                raise ConformanceError(f"{entry['file']}: a good fixture says what it shows")
        elif kind == "bad":
            expect = entry.get("expect")
            if (not isinstance(entry.get("rule"), str) or not entry["rule"] or not isinstance(expect, dict)
                    or not isinstance(expect.get("keyword"), str) or not isinstance(expect.get("at"), str)):
                raise ConformanceError(f"{entry['file']}: a bad fixture names its rule and what to expect")
        else:
            raise ConformanceError(f"{entry['file']}: fixtures live under good/ or bad/")
    return entries

def _inventory(folder: Path, name: str, starts: tuple[str, ...]) -> set[str]:
    root, found = folder / name, set()
    pending = [_check_under(root / start, folder) for start in starts]
    try:
        while pending:
            directory = pending.pop()
            try:
                with os.scandir(directory) as scan: entries = list(scan)
            except FileNotFoundError:
                if directory in (root / start for start in starts): continue
                raise
            for entry in entries:
                path, st = Path(entry.path), entry.stat(follow_symlinks=False)
                if _stat_is_link(st): raise ConformanceError(f"{path}: symlink or junction is not allowed")
                if path.name.endswith(".json"):
                    if not stat.S_ISREG(st.st_mode): raise ConformanceError(f"{path}: not a regular file")
                    found.add(path.relative_to(root).as_posix())
                elif stat.S_ISDIR(st.st_mode): pending.append(path)
    except OSError as exc:
        raise ConformanceError(f"{root}: cannot inventory files ({type(exc).__name__})") from None
    return found

def fixture_files(folder: Path) -> set[str]:
    return _inventory(Path(folder), "fixtures", ("good", "bad"))

def check_entry(schemas: SchemaSet, entry: dict) -> str | None:
    """None when the fixture behaves as the index says, else what went wrong."""
    return check_instance(schemas, entry, read_json(_safe_rel(schemas.folder / "fixtures", entry["file"], root=schemas.folder), root=schemas.folder))

def check_instance(schemas: SchemaSet, entry: dict, instance: Any) -> str | None:
    """``check_entry`` for a fixture that is already read."""
    errors = leaf_errors(schemas.validator(entry["schema"]), instance)
    if entry["file"].startswith("good/"):
        if errors:
            keyword, location, message = errors[0]
            return f"refused, but it is a good fixture: {keyword} at {location or '/'}: {message[:200]}"
        return None
    if not errors:
        return f"accepted, but it breaks a rule: {entry['rule']}"
    expect = entry["expect"]
    if not any(keyword == expect["keyword"] and location == expect["at"] for keyword, location, _ in errors):
        seen = sorted({f"{keyword} at {location or '/'}" for keyword, location, _ in errors})
        return f"refused, but not for its own rule ({expect['keyword']} at {expect['at'] or '/'}); saw: {'; '.join(seen)[:400]}"
    return None

VECTOR_RULES = ("call.profile", "approval.binding", "approval.lifecycle", "transcript.projection", "queue.delivery",
                "task.derivation", "start.intent", "event.cursor", "event.page")

def load_vectors(folder: Path) -> list[dict]:
    """The vectors of a folder (``vectors/index.json``), or none when the folder has no vectors."""
    entries = _entries(Path(folder), "vectors")
    for entry in entries:
        if not all(isinstance(entry.get(k), str) and entry[k] for k in ("rule", "shows")):
            raise ConformanceError("a vector needs 'file', 'rule' and 'shows'")
        if entry["rule"] not in VECTOR_RULES:
            raise ConformanceError(f"{entry['file']}: no rule named {entry['rule']!r}")
    return entries

def vector_files(folder: Path) -> set[str]:
    return _inventory(Path(folder), "vectors", ("",)) - {"index.json"}

def _walk_dicts(value: Any, match) -> Iterator[dict]:
    # A stack of child iterators keeps memory proportional to depth, even for wide arrays.
    stack, active = [(None, iter((value,)))], set()
    while stack:
        parent, children = stack[-1]
        try: node = next(children)
        except StopIteration:
            active.discard(parent)
            stack.pop()
            continue
        if not isinstance(node, (dict, list)): continue
        if id(node) in active: raise ConformanceError("cyclic record")
        active.add(id(node))
        if isinstance(node, dict) and match(node): yield node
        stack.append((id(node), iter(node.values() if isinstance(node, dict) else node)))

def approvals_in(value: Any) -> Iterator[dict]:
    """Every approval record inside a JSON value: on its own, in an event's payload, in a method's answer."""
    return _walk_dicts(value, lambda d: {"approval_id", "effect", "digest", "rendered"} <= d.keys())

def _misfit(schemas: SchemaSet, ref: str, instance: Any) -> str | None:
    errors = leaf_errors(schemas.validator(ref), instance)
    return f"{errors[0][0]} at {errors[0][1] or '/'}: {errors[0][2][:160]}" if errors else None

def _exact(value) -> str:
    """A value as text that keeps what ``==`` in this language loses: 1 is not 1.0 and 0 is not -0.0."""
    return json.dumps(value, sort_keys=True, allow_nan=False)

def events_in(value: Any) -> Iterator[dict]:
    """Every event inside a value, wherever it sits: an object with the envelope of event.v1."""
    return _walk_dicts(value, lambda d: {"seq", "session_id", "type", "source", "trust", "payload"} <= d.keys()
                       and isinstance(d["payload"], dict))

def check_vector(schemas: SchemaSet, entry: dict) -> str | None:
    """None when the vector agrees with its rule, else what does not."""
    return judge_vector(schemas, entry["rule"], read_json(_safe_rel(schemas.folder / "vectors", entry["file"], root=schemas.folder), root=schemas.folder))

def judge_vector(schemas: SchemaSet, rule: str, vector: dict) -> str | None:
    """The same for a vector that is already read, so that a test can hand over one it has changed."""
    fit = lambda ref, inst: _misfit(schemas, ref, inst)
    if rule == "call.profile":
        expect = vector["expect"]
        try:
            call = rules.call_of(vector["tool"], vector["input_text"], vector["cwd"])
        except rules.Refused as r:
            return None if expect.get("refused") == r.code else f"refused as '{r.code}', expected {expect}"
        text = rules.text_of(call)
        if "refused" in expect: return f"taken as {text[:80]}, expected the refusal '{expect['refused']}'"
        if text != expect["call_text"]: return f"the call's text is {text[:200]!r}, expected {expect['call_text'][:200]!r}"
        if rules.unnormalised(call["input"]):
            return "the bound input holds a number that is not normalised (an integral float, or minus zero)"
        if "input" in expect and _exact(call["input"]) != _exact(expect["input"]): return "the bound input is not the vector's"
        try:
            again = rules.call_of(vector["tool"], rules.text_of(call["input"]), vector["cwd"])
        except rules.Refused as r:
            return f"the call's own canonical text is refused on reading it again ({r.code})"
        if rules.text_of(again) != text: return "the call's canonical text reads back as another call"
        effect = {"kind": "engine_tool", "engine": "claude_code", "session_id": None, "run_id": "run-vector", **call}
        return f"the call does not fit an engine-tool effect: {m}" if (m := fit("approval.v1.json#/$defs/engine_tool_effect", effect)) else None
    if rule == "approval.binding":
        record = vector["record"]
        if m := fit("approval.v1.json", record): return f"the record does not fit approval.v1: {m}"
        if (found := rules.approval_problems(record)) != vector["expect"]:
            return f"the rule finds {found}, the vector says {vector['expect']}"
        if "effect_text" in vector:
            try:
                text = rules.effect_bytes(record["digest_form"], record["effect"]).decode("utf-8")
            except rules.Refused as r:
                return f"the effect has no canonical bytes ({r.code}), and the vector gives some"
            return "the effect's canonical text differs from the vector's" if text != vector["effect_text"] else None
        return None
    if rule == "approval.lifecycle":
        binding = vector.get("binding")
        if binding is not None and (m := fit("approval.v1.json#/$defs/binding", binding)):
            return f"the private binding does not fit approval.v1's: {m}"
        model = rules.ApprovalModel(vector["record"], binding)
        records = [("the starting record, as the model restores it", copy.deepcopy(model.record))]
        for n, step in enumerate(vector["steps"], 1):
            before = (_exact(model.record), _exact(model.binding))
            if "core" in step:
                core = dict(step["core"])
                happening = core.pop("happening")
                try:
                    if happening == "change": model.change(**core)
                    elif happening == "consume": model.consume(core["revision"], core["digest"], core.get("binding"))
                    elif happening == "restart": model = rules.ApprovalModel(model.record, model.binding, model.receipts)
                    else: return f"step {n}: nothing the core does is called {happening!r}"
                    result = "ok"
                except rules.Refused as r:
                    result = r.code
                if result != step["result"]: return f"step {n}: the rule gives '{result}', the vector says '{step['result']}'"
                if result != "ok" and (_exact(model.record), _exact(model.binding)) != before:
                    return f"step {n}: a refused step changed the record or the binding"
            else:
                req = step["request"]
                ans = model.call(step["principal"], req["method"], req["params"], step["at"])
                if _exact(ans) != _exact(step["answer"]): return f"step {n}: the answer differs from the vector's"
                if m := fit("methods.v1.json#/$defs/exchange", dict(req, answer=ans)):
                    return f"step {n}: the call and its answer do not fit the method table: {m}"
            if _exact(model.record) != _exact(step["record"]): return f"step {n}: the record after the step is not the vector's"
            if _exact(model.binding) != _exact(binding):
                return f"step {n}: the private binding changed; nothing a client or the core does here changes it"
            records.append((f"step {n}", step["record"]))
        for where, rec in records:
            if m := fit("approval.v1.json", rec): return f"{where}: the record does not fit approval.v1: {m}"
            if found := rules.approval_problems(rec): return f"{where}: the record does not agree with itself: {found}"
        return None
    if rule == "transcript.projection":
        pos = 0
        for n, ev in enumerate(vector["events"], 1):
            if m := fit("event.v1.json", ev): return f"event {n} does not fit event.v1: {m}"
            if ev["session_id"] != vector["events"][0]["session_id"]: return f"event {n} belongs to a different log"
            first = ev["seq"]
            if ev["type"] == "replay.gap":
                if rules.gap_problem(ev): return f"event {n} is not a valid replay gap"
                first = ev["payload"]["from"]
            if first != pos + 1: return f"event {n} does not continue the log at position {pos + 1}"
            pos = ev["seq"]
        for n, line in enumerate(vector["lines"], 1):
            if m := fit("transcript.line.v1.json", line): return f"line {n} does not fit transcript.line.v1: {m}"
        found = rules.transcript_problems(vector["events"], vector["lines"])
        return None if found == vector["expect"] else f"the rule finds {found}, the vector says {vector['expect']}"
    if rule == "queue.delivery":
        model, records = rules.DeliveryModel(vector["item"]), [("the starting item", vector["item"])]
        for n, step in enumerate(vector["steps"], 1):
            happening, facts, ev = step["happening"], step.get("facts"), step.get("event")
            if ev is not None and (m := fit("event.v1.json", ev)): return f"step {n}: the event does not fit event.v1: {m}"
            if happening == "begin" and step.get("refused") != "binding" and (m := fit("queue.item.v1.json#/$defs/delivery_binding", facts)):
                return f"step {n}: the binding does not fit queue.item.v1's: {m}"
            if happening == "accepted":
                if ev is None or ev["type"] != "input.accepted" or ev["turn_id"] != ev["payload"]["turn_id"]:
                    return f"step {n}: an acceptance is an input.accepted event, filed under the turn it names"
                p = ev["payload"]
                facts = {"delivery_id": p["delivery_id"], "session_id": ev["session_id"], "run_id": ev["run_id"], "turn_id": p["turn_id"], "how": p["how"]}
            elif happening == "written" and ev is not None:
                if ev["type"] != "steer.sent": return f"step {n}: a write into a turn is a steer.sent event"
                p = ev["payload"]
                facts = {"delivery_id": p["delivery_id"], "item_id": p["item_id"], "session_id": ev["session_id"], "run_id": ev["run_id"], "turn_id": ev["turn_id"]}
            before = _exact([model.item, model.binding, model.written])
            try:
                model.step(happening, facts)
            except rules.Refused as r:
                if step.get("refused") != r.code: return f"step {n}: refused as '{r.code}', the vector says {step.get('refused') or step.get('item')}"
                if _exact([model.item, model.binding, model.written]) != before:
                    return f"step {n}: a refused step changed the item, its binding or the record of its write"
            else:
                if "refused" in step: return f"step {n}: taken, the vector says refused '{step['refused']}'"
                if model.item != step["item"]: return f"step {n}: the item after is {model.item}, the vector says {step['item']}"
                records.append((f"step {n}", step["item"]))
            if model.evidence != step.get("evidence", []):
                return f"step {n}: the acceptances kept for reconciliation are {model.evidence}, the vector says {step.get('evidence', [])}"
        for where, rec in records:
            if m := fit("queue.item.v1.json", rec): return f"{where}: the item does not fit queue.item.v1: {m}"
        return None
    if rule == "task.derivation":
        for n, ev in enumerate(vector["events"], 1):
            if m := fit("event.v1.json", ev): return f"event {n} does not fit event.v1: {m}"
        if m := fit("mcp.task.v1.json", vector["task"]): return f"the task does not fit mcp.task.v1: {m}"
        if vector["source"] == "run":
            m = fit("run.view.v1.json", vector["view"])
            wanted = None if m else rules.task_of_run(vector["view"], vector["events"], vector["pending_approval_ids"])
        elif vector["source"] == "turn":
            m = fit("session.v1.json", vector["session"])
            wanted = None if m else rules.task_of_turn(vector["session"], vector["turn_id"], vector["events"], vector["pending_approval_ids"])
        else:
            return "the task source must be a run or a turn"
        if m: return f"the source record does not fit its schema: {m}"
        log_id = wanted["session_id"] or "run:" + wanted["run_id"]
        if any(ev["session_id"] != log_id for ev in vector["events"]): return "the task history includes an event from a different log"
        found = rules.task_problems(wanted, vector["task"])
        return None if found == vector["expect"] else f"the rule finds {found}, the vector says {vector['expect']}"
    if rule == "start.intent":
        declared, req, expect = vector["declared"], vector["request"], vector["expect"]
        key = rules.start_key_of(req, declared)
        pre = rules.start_intent_text(req, declared) if key is not None and declared is not None else None
        if pre != expect["preimage"]: return f"the preimage is {pre!r}, the vector says {expect['preimage']!r}"
        if not rules._same(key, expect["start_key"]): return f"the start_key is {key}, the vector says {expect['start_key']}"
        if key is not None and (m := fit("run.record.v1.json#/$defs/start_key", key)): return f"the start_key does not fit run.record.v1's: {m}"
        if "stored" in vector:
            if m := fit("run.record.v1.json#/$defs/start_key", vector["stored"]): return f"the stored start_key does not fit run.record.v1's: {m}"
            if (retry := rules.start_retry(vector["stored"], req, declared)) != expect["retry"]:
                return f"against the stored key the rule says '{retry}', the vector says '{expect['retry']}'"
        return None
    if rule == "event.cursor":
        if m := fit("common.v1.json#/$defs/cursor", vector["cursor"]): return f"the cursor does not fit common.v1's: {m}"
        log = vector["log"]
        if log is not None and not isinstance(log, dict): return "the log must be an object or null"
        cur = dict(vector["cursor"], epoch=vector["epoch"], seq=0 if log is None else log.get("high_water"))
        if m := fit("common.v1.json#/$defs/cursor", cur): return f"invalid daemon epoch or log high-water mark: {m}"
        ans = rules.cursor_answer(vector["cursor"], log, vector["epoch"])
        return None if rules._same(ans, vector["expect"]) else f"the rule answers {ans}, the vector says {vector['expect']}"
    if rule == "event.page":
        ex = {"method": vector["method"], "params": vector["params"], "answer": vector["page"]}
        if m := fit("methods.v1.json#/$defs/exchange", ex): return f"the request and its page do not fit the method table: {m}"
        if vector["method"] not in ("events.read", "events.follow") or vector["page"]["code"] != "ok":
            return "an event page requires a successful events.read or events.follow answer"
        if "raw" in vector:
            asked = dict(vector["params"], projection="raw")
            if m := fit("methods.v1.json#/$defs/exchange", dict(ex, params=asked, answer=vector["raw"])):
                return f"the raw page does not fit the method table: {m}"
            found = rules.transcript_page_problems(vector["params"], vector["raw"], vector["page"])
        else:
            found = rules.page_problems(vector["params"], vector["page"])
        return None if found == vector["expect"] else f"the rule finds {found}, the vector says {vector['expect']}"
    return f"no rule named {rule!r}"

def folders() -> list[Path]:
    # REPO itself may be a linked ancestor. Check every component below it.
    return [path for name in SCHEMA_FOLDERS if (path := _safe_rel(REPO, name, checked={REPO})).is_dir()]

def main() -> int:
    """One line for every fixture and vector (full checks run via unittest discover -s conformance)."""
    failures = total = 0
    for folder in folders():
        schemas, name, fixtures_root, checked = SchemaSet(folder), folder.relative_to(REPO).as_posix(), folder / "fixtures", set()
        for entry in load_index(folder):
            total += 1
            instance = read_json(_safe_rel(fixtures_root, entry["file"], root=folder, checked=checked), root=folder)
            problem = check_instance(schemas, entry, instance)
            failures += problem is not None
            print(f"{'FAIL' if problem else 'ok  '} {name}/fixtures/{entry['file']}" + (f": {problem}" if problem else ""))
            if problem is None and entry["file"].startswith("good/"):
                for record in approvals_in(instance):
                    if found := rules.approval_problems(record):
                        failures += 1
                        print(f"FAIL {name}/fixtures/{entry['file']}: an approval in it does not agree with itself: {found}")
        for entry in load_vectors(folder):
            total += 1
            problem = check_vector(schemas, entry)
            failures += problem is not None
            print(f"{'FAIL' if problem else 'ok  '} {name}/vectors/{entry['file']}" + (f": {problem}" if problem else ""))
    print(f"{total} fixtures and vectors, {failures} failed. The consistency checks are not run by this command: "
          "python -m unittest discover -s conformance")
    return 1 if failures or not total else 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConformanceError as exc:
        print(f"conformance files are inconsistent: {exc}", file=sys.stderr)
        raise SystemExit(2)
