"""Bind proof contracts and implementation symbols without a Rust toolchain."""

import ast
import copy
import hashlib
import json
import re
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from . import surface_a_anticheat as a
else:
    import surface_a_anticheat as a

SurfaceViolation = a.SurfaceViolation

@dataclass
class SurfaceBResult:
    ok: bool
    violations: list[SurfaceViolation]
    metrics: dict

_TOKEN = re.compile(r"""(?://[^\n]*|([bc]"(?:\\.|[^"\\])*+"|b'(?:\\.|[^'\\\n])'|"""
                    r"[A-Za-z0-9_]++|[(){}\[\],;]|<==>|==>|=~=|::|->|=>"
                    r"|&&&?|\|\|\|?|!=|==|<=|>=|\.\.=?|<<|>>"
                    r"""|"(?:\\.|[^"\\])*+"|'(?:\\.|[^'\\\n])'|\S))\s*+""", re.ASCII)
_TLA_DEF = re.compile(r"^(\w+)(?:\([^)\n]*\))?\s*==(?!=)|^====+", re.M)
_TLA_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\\\w+|\w+|/\\|\\/|=>|<=|>=|==|->|\S')

def normalize_rust_tokens(source: str) -> list[str]:
    """Keep literal contents intact, even when they contain comment delimiters."""
    if "/*" not in source and 'r#' not in source and 'r"' not in source:
        return list(filter(None, _TOKEN.findall(source)))
    # Isolate literals and nested block comments before tokenizing intervening spans.
    tokens, start = [], 0
    while match := a._OPAQUE.search(source, start):
        tokens.extend(_TOKEN.findall(source, start, match.start()))
        start = match.end()
        if match[0] == "/*":
            depth = 1
            while depth:
                edge = a._BLOCK.search(source, start)
                if not edge:
                    raise ValueError("unclosed block comment")
                depth += 1 if edge[0] == "/*" else -1
                start = edge.end()
        elif not match[0].startswith("//"):
            tokens.append(match[0])
    tokens.extend(_TOKEN.findall(source, start))
    return tokens

def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

_end = a._end

def _rust_body(tokens, symbol):
    owner, _, name = symbol.rpartition("::")
    i, found = 0, []
    while i < len(tokens):
        if tokens[i] == "impl" and owner:
            start = tokens.index("{", i)
            header = " ".join(tokens[i + 1:start])
            header = header.split(" where ")[0].split(" for ")[-1]
            if re.match(rf"^(?:<.*?> )?(?:\w+ :: )*{re.escape(owner)}(?: |$)", header):
                try:
                    found.append(_rust_body(tokens[start + 1:_end(tokens, start) - 1], name))
                except LookupError:
                    pass
            i = start
        elif tokens[i] == "fn" and not owner and tokens[i + 1] == name:
            start = i + 2
            while tokens[start] not in ("{", ";"):
                start = _end(tokens, start) if tokens[start] in ("(", "[") else start + 1
            if tokens[start] == "{":
                found.append(tokens[start:_end(tokens, start)])
            i = start
        i = _end(tokens, i) if tokens[i] == "{" else i + 1
    if not found:
        raise LookupError(f"missing Rust symbol {symbol}")
    if len(found) > 1:
        raise ValueError(f"ambiguous Rust symbol {symbol}")
    return found[0]

def extract_rust_fn_body_hash(source: str, symbol: str) -> str:
    return _sha(" ".join(_rust_body(normalize_rust_tokens(source), symbol)))

def extract_verus_spec_clause(source: str, fn_name: str) -> dict:
    return _verus_index(normalize_rust_tokens(source))[0][fn_name]

def _proof_positions(tokens):
    positions = {}
    for i, token in enumerate(tokens):
        if token == "proof" and tokens[i + 1] == "fn":
            name = tokens[i + 2]
            if name in positions:
                raise ValueError(f"duplicate proof fn {name}")
            positions[name] = i
    return positions

def _verus_clause(tokens, positions, fn_name):
    left = tokens.index("(", positions[fn_name])
    right = _end(tokens, left)
    params = [tokens[i - 1] for i in range(left + 1, right) if tokens[i] == ":"]
    # A match expression in the contract has its own braces.
    i = right
    while tokens[i] not in ("{", ";"):
        if tokens[i] == "match":
            i = _end(tokens, tokens.index("{", i))
        elif tokens[i] in ("(", "["):
            i = _end(tokens, i)
        else:
            i += 1
    header = tokens[right:i]
    if tokens[i] != "{" or "ensures" not in header:
        raise ValueError(f"E_AV_SPEC_DRIFT: missing ensures in {fn_name}")
    post = header.index("ensures")
    req = header[header.index("requires") + 1:post] if "requires" in header else []
    ens = header[post + 1:header.index("decreases") if "decreases" in header else None]
    calls = {t for t, n in zip(ens, ens[1:]) if t.isidentifier() and n == "("}
    if not (set(params).intersection(ens) or calls - {"true", "false", "as"}):
        raise ValueError(f"E_AV_SPEC_DRIFT: non-relational ensures in {fn_name}")
    return dict(params=params, requires=req, ensures=ens, spec_hash=_sha(" ".join(tokens[left:i])), body=i)

def _verus_index(tokens):
    """Keep declarations, constants, contracts and executable tests. Omit proof bodies."""
    positions = _proof_positions(tokens)
    declarations, clauses, start = [], {}, 0
    for name in positions:
        clause = _verus_clause(tokens, positions, name)
        opening = clause.pop("body")
        declarations.extend(tokens[start:opening])
        start = _end(tokens, opening)
        clauses[name] = clause
    return clauses, _sha(" ".join(declarations + tokens[start:]))

def extract_verus_specs_hash(source: str) -> str:
    return _verus_index(normalize_rust_tokens(source))[1]

def extract_kani_harness_spec_hash(source: str, harness_name: str) -> str:
    return _kani_hash(normalize_rust_tokens(source), harness_name)

def _kani_hash(tokens, name):
    body = _rust_body(tokens, name)
    i = next(i for i, t in enumerate(tokens) if t == "fn" and tokens[i + 1] == name)
    # Ignore separators nested inside attributes when finding the item boundary.
    start, depth = i, 0
    while start and (depth or tokens[start - 1] not in (";", "}")):
        start -= 1
        depth += (tokens[start] == "]") - (tokens[start] == "[")
    end = tokens.index("{", i) + len(body)
    header = " ".join(tokens[start:i])
    code = " ".join(body)
    if "kani :: proof" not in header or "kani :: stub" in " ".join(tokens):
        raise ValueError(f"E_AV_SPEC_DRIFT: missing proof or stub in {name}")
    if not re.search(r"\bkani :: any (?:\(|:: <)", code) or not re.search(r"\bkani :: cover ! \( [^,)]", code):
        raise ValueError(f"E_AV_SPEC_DRIFT: missing symbolic input or cover in {name}")
    implicit = (name == "ring_record_header_panic_free" and "parse_ring_record_header (" in code
                and {"is_ok", "is_err"} <= set(body))
    if not implicit and not re.search(r"\bassert(?:_eq|_ne)? ! \( [^,)]", code):
        raise ValueError(f"E_AV_SPEC_DRIFT: missing assertion in {name}")
    return _sha(" ".join(tokens[start:end]))

def _tla_index(source):
    text = a.strip_tla_comments(source)
    matches = list(_TLA_DEF.finditer(text))
    formulas = {}
    for m, end in zip(matches, [m.start() for m in matches[1:]] + [len(text)]):
        if m[1]:
            body = _TLA_TOKEN.findall(text[m.end():end])
            if not body or m[1] in formulas:
                raise ValueError(f"empty or ambiguous TLA formula {m[1]}")
            formulas[m[1]] = _sha(" ".join(body))
    return formulas, _sha(" ".join(_TLA_TOKEN.findall(text)))

def extract_tla_formula_hash(source: str, symbol: str) -> str:
    return _tla_index(source)[0][symbol]

def _prod_module_hash(path, source):
    if path.endswith(".toml"):
        return _sha(source)
    if path.endswith(".rs"):
        return _sha(" ".join(normalize_rust_tokens(source) if isinstance(source, str) else source))
    tree = ast.parse(source) if isinstance(source, str) else source
    scopes = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    for node in ast.walk(tree):
        if isinstance(node, scopes) and ast.get_docstring(node, clean=False) is not None:
            del node.body[0]
    return _sha(ast.dump(tree, include_attributes=False))

def _python_symbols(source):
    def functions(nodes, prefix=""):
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield prefix + node.name, node
            elif isinstance(node, ast.ClassDef) and not prefix:
                yield from functions(node.body, node.name + ".")
    symbols = {}
    tree = ast.parse(source) if isinstance(source, str) else source
    for name, node in functions(tree.body):
        symbols[name] = None if name in symbols else node
    return symbols

def extract_python_symbol_hash(source: str, symbol: str) -> str:
    return _python_hash(_python_symbols(source)[symbol])

def _python_hash(node):
    if node is None:
        raise ValueError("ambiguous Python symbol")
    if ast.get_docstring(node, clean=False) is not None:
        node = copy.copy(node)
        node.body = node.body[1:]
    return _sha(ast.dump(node, include_attributes=False))

TLA = "verification/tla/LeaseCommitPoint.tla"
CONFIG = "verification/tla/LeaseCommitPoint.cfg"
MANIFEST = "verification/kani/Cargo.toml"
BRIDGE = "verification/tla/transpec_bridge.md"
PYTHON = ["core/recursion_core/" + p for p in ("plugin_host/shm_ring.py", "plugin_host/ring_lease.py", "workspace/replay.py")]
_ACTIONS = "Acquire Write Commit Deliver Abort Pin Unpin Advance Retire Reclaim Crash Recover".split()
_PROPERTIES = "CommitPoint NoSeqReissue CommittedDurable CrashRecoveryLiveness CommittedEventuallyDelivered".split()

def _rows(source):
    for row in source.splitlines():
        if row.startswith("|") and not row.startswith(("| TLA ", "| ---")):
            yield [cell.strip().strip(chr(96)) for cell in row.strip("|").split("|")]

def check_transpec_bridge(bridge_path, repo_root, *, require_native=False, catalog=None, indexes=None):
    rust = repo_root / "native/crates/csl-ring-verus/src/ring_state.rs"
    if not rust.exists() and require_native:
        return [SurfaceViolation("E_AV_STALE_BINDING", "bridge", a._path(rust), "missing native source")]
    try:
        if catalog is None:
            catalog = json.loads((repo_root / "verification/anti_vacuity/mutants_catalog.json").read_text("ascii"))
        model = _tla_index((repo_root / TLA).read_text("utf-8"))[0]
        code = a._mask((repo_root / "verification/verus/src/ring_proofs.rs").read_text("utf-8"))
        proofs = set(re.findall(r"\b(?:spec|proof)\s+fn\s+(\w+)", code))
        if indexes is None:
            indexes = {p: _python_symbols((repo_root / p).read_text("utf-8")) for p in PYTHON}
        native = indexes.get(rust.relative_to(repo_root).as_posix())
        if native is None and rust.exists():
            native = normalize_rust_tokens(rust.read_text("utf-8"))
        rows = list(_rows(bridge_path.read_text("utf-8")))
        if sorted(row[0] for row in rows) != sorted(_ACTIONS + _PROPERTIES):
            raise ValueError("bridge inventory changed")
        actual, rust_actual = {}, {}
        for action, target, proof, methods, symbols in rows:
            if action not in model or proof not in proofs or target not in ("PT-01", "PT-02"):
                raise ValueError(f"invalid bridge row {action}")
            for symbol in re.split(r",\s*", symbols):
                node, = [indexes[p][symbol] for p in PYTHON if symbol in indexes[p]]
                if symbol not in actual:
                    actual[symbol] = _python_hash(node)
            if native is not None:
                for method in re.split(r",\s*", methods):
                    if method not in rust_actual:
                        rust_actual[method] = _sha(" ".join(_rust_body(native, method)))
        if native is not None and rust_actual != catalog["bridge_rust_hashes"]:
            raise ValueError("bridge Rust body changed")
        if actual != catalog["bridge_python_hashes"] or _sha(json.dumps(rows)) != catalog["bridge_rows_hash"]:
            raise ValueError("bridge mapping or Python body changed")
    except (OSError, ValueError, SyntaxError, LookupError) as exc:
        return [SurfaceViolation("E_AV_SPEC_DRIFT", "bridge", a._path(bridge_path), str(exc))]
    return []

def _index(path, source):
    if path.endswith((".tla", ".cfg")):
        return _tla_index(source)
    if path == MANIFEST:
        return {}, _sha(source)
    tokens = normalize_rust_tokens(source)
    if "/verus/" in path:
        return _verus_index(tokens)
    return tokens, _sha(" ".join(tokens)) if "/kani/" in path and path.endswith(".rs") else None

def check_spec(binding, source, *, index=None):
    path, target = binding["proof_file"], binding["target_id"]
    try:
        items, digest = index or _index(path, source)
        if digest is not None and digest != binding["spec_body_hash"]:
            raise ValueError("module declarations changed")
        name = binding.get("proof_fn") or binding["proof_symbol"]
        expected = {name: binding["spec_hash"]} | binding.get("related_specs", {})
        if expected[name] != binding["spec_hash"]:
            raise ValueError("conflicting primary contract")
        if target.startswith("PV-"):
            contract = items[name]["requires"] + items[name]["ensures"]
            if not any(t == binding["spec_fn"] and n == "(" for t, n in zip(contract, contract[1:])):
                raise ValueError(f"missing {binding['spec_fn']}")
            actual = {key: items[key]["spec_hash"] for key in expected}
        elif target.startswith("PK-"):
            actual = {key: _kani_hash(items, key) for key in expected}
        elif target.startswith("PT-"):
            actual = {key: items[key] for key in expected}
        else:
            raise ValueError("unknown proof kind")
        if actual != expected:
            raise ValueError("contract changed")
    except (ValueError, LookupError, StopIteration) as exc:
        return [SurfaceViolation("E_AV_SPEC_DRIFT", "B", path, f"{target}: {exc}")]
    return []

def check_cargo_pins(source, pins):
    if not isinstance(pins, dict) or not {"libc", "lz4_flex"} <= pins.keys():
        raise ValueError("incomplete Cargo pins")
    packages = tomllib.loads(source)["package"]
    for name, pin in pins.items():
        found = [{k: p[k] for k in ("version", "checksum")} for p in packages if p["name"] == name]
        if found != [pin]:
            raise ValueError(f"missing, duplicate or changed Cargo pin for {name}")

def bind_all(catalog, repo_root, *, require_native=False):
    started = time.perf_counter()
    errors, times, proofs, indexes, deferred = [], {}, {}, {}, []
    bindings = catalog["bindings"]
    modules = {b["proof_file"] for b in bindings}
    production = {b["prod_file"] for b in bindings}
    full = "schema" in catalog or "module_spec_hashes" in catalog
    if full:
        modules.update((MANIFEST, CONFIG))
        modules.update(catalog.get("module_spec_hashes", {}))
        modules.update(p.relative_to(repo_root).as_posix() for p in (repo_root / "verification/kani/src").rglob("*.rs"))
        production.update(catalog.get("prod_module_hashes", {}))
        production.update(PYTHON)
        if "cargo_lock_pins" in catalog:
            production.add("native/Cargo.lock")

    def load(path):
        source = (repo_root / path).read_text("utf-8")
        if path == "native/Cargo.lock":
            check_cargo_pins(source, catalog["cargo_lock_pins"])
            return {}, None
        if path.endswith(".toml"):
            return {}, _prod_module_hash(path, source)
        parsed = normalize_rust_tokens(source) if path.endswith(".rs") else ast.parse(source)
        digest = _prod_module_hash(path, parsed) if full and "prod_module_hashes" in catalog else None
        return (parsed if path.endswith(".rs") else _python_symbols(parsed)), digest

    # Overlap independent production parsing with the proof scan on free-threaded Python.
    with ThreadPoolExecutor(max_workers=5) as pool:
        tasks = {p: pool.submit(load, p) for p in sorted(production)} if full else {}
        for path in sorted(modules):
            try:
                proofs[path] = _index(path, (repo_root / path).read_text("utf-8"))
                digest = proofs[path][1]
                if full and digest is not None and digest != catalog["module_spec_hashes"][path]:
                    raise ValueError("module contract changed")
            except (OSError, ValueError, LookupError) as exc:
                errors.append(SurfaceViolation("E_AV_SPEC_DRIFT", "B", path, str(exc)))
        for path in sorted(production):
            try:
                items, digest = tasks[path].result() if full else load(path)
                indexes[path] = items
                if full and "prod_module_hashes" in catalog and digest != catalog["prod_module_hashes"].get(path):
                    raise ValueError("production module changed")
            except FileNotFoundError:
                if not require_native and path.startswith("native/"):
                    deferred.append(path)
                elif full:
                    errors.append(SurfaceViolation("E_AV_STALE_BINDING", "B", path, "missing production module"))
            except (OSError, ValueError, SyntaxError, TypeError, KeyError) as exc:
                errors.append(SurfaceViolation("E_AV_STALE_BINDING", "B", path, str(exc)))
    if full:
        errors.extend(check_transpec_bridge(repo_root / BRIDGE, repo_root, require_native=require_native,
                                            catalog=catalog, indexes=indexes))
    index_ms = (time.perf_counter() - started) * 1000
    for binding in bindings:
        before = time.perf_counter()
        target, proof, prod = (binding[k] for k in ("target_id", "proof_file", "prod_file"))
        if proof in proofs:
            errors.extend(check_spec(binding, None, index=proofs[proof]))
        try:
            expected = binding["prod_body_hash"]
            if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
                raise ValueError("invalid production digest")
            if prod not in deferred:
                items, symbol = indexes[prod], binding["prod_symbol"]
                actual = _sha(" ".join(_rust_body(items, symbol))) if prod.endswith(".rs") else _python_hash(items[symbol])
                if actual != expected.lower():
                    raise ValueError("production body hash changed")
        except (ValueError, TypeError, LookupError) as exc:
            errors.append(SurfaceViolation("E_AV_STALE_BINDING", "B", prod, f"{target}: {exc}"))
        times[target] = (time.perf_counter() - before) * 1000
    samples = sorted(times.values())
    p95 = samples[(95 * len(samples) - 1) // 100] if samples else float("inf")
    total = (time.perf_counter() - started) * 1000
    return SurfaceBResult(not errors, errors, dict(per_binding_ms=times, index_ms=index_ms, total_ms=total, p95_ms=p95,
                          deferred_native=bool(deferred), deferred_files=deferred))
