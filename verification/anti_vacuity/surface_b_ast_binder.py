"""Bind proof contracts and implementation symbols without a Rust toolchain."""

import ast, dataclasses, functools, hashlib, json, re, time, tomllib

if __package__:
    from . import surface_a_anticheat as a
else:
    import surface_a_anticheat as a
SurfaceViolation = a.SurfaceViolation

@dataclasses.dataclass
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

def _end(tokens, i):
    left, right, depth = tokens[i], {"{": "}", "[": "]", "(": ")"}[tokens[i]], 1
    while depth:
        j = tokens.index(right, i + 1)
        depth += tokens[i + 1:j].count(left) - 1
        i = j
    return i + 1

def _rust_bodies(tokens, *, spans=False):
    bodies, owner, i = {}, "", 0
    while i < len(tokens):
        token = tokens[i]
        if token == "impl":
            start = tokens.index("{", i)
            header = " ".join(tokens[i + 1:start]).split(" where ")[0].split(" for ")[-1]
            match = re.match(r"^(?:<.*?> )?(?:\w+ :: )*(\w+)", header)
            owner, i = (match[1] + "::" if match else None), start + 1
        elif token == "fn" and owner is not None and tokens[i + 1].isidentifier():
            name, start = owner + tokens[i + 1], i + 2
            while tokens[start] not in ("{", ";"):
                start = _end(tokens, start) if tokens[start] in ("(", "[") else start + 1
            i, fn = start + 1, i
            if tokens[start] == "{":
                i = _end(tokens, start)
                body = (fn, start, i) if spans else tokens[start:i]
                bodies[name] = None if name in bodies else body
        else:
            if token == "}":
                owner = ""
            i = _end(tokens, i) if token in ("{", "(", "[") else i + 1
    return bodies

def _rust_body(tokens, symbol):
    bodies = tokens if isinstance(tokens, dict) else _rust_bodies(tokens)
    if (body := bodies[symbol]) is None:
        raise ValueError(f"ambiguous Rust symbol {symbol}")
    return body

def _verus_index(tokens):
    """Keep declarations, constants, contracts and executable tests. Omit proof bodies."""
    clauses, declarations, names, start, pos = {}, [], set(), 0, -1
    for _ in range(tokens.count("fn")):
        pos = tokens.index("fn", pos + 1)
        if not pos or tokens[pos - 1] not in ("spec", "proof"):
            continue
        names.add(name := tokens[pos + 1])
        if tokens[pos - 1] == "spec":
            continue
        if name in clauses:
            raise ValueError(f"duplicate proof fn {name}")
        left = tokens.index("(", pos)
        i = right = _end(tokens, left)
        params = [tokens[i - 1] for i in range(left + 1, right) if tokens[i] == ":"]
        # A match expression in the contract has its own braces.
        while tokens[i] not in ("{", ";"):
            if tokens[i] == "match":
                i = tokens.index("{", i)
            i = _end(tokens, i) if tokens[i] in ("(", "[", "{") else i + 1
        header = tokens[right:i]
        if tokens[i] != "{" or "ensures" not in header:
            raise ValueError(f"E_AV_SPEC_DRIFT: missing ensures in {name}")
        post = header.index("ensures")
        req = header[header.index("requires") + 1:post] if "requires" in header else []
        ens = header[post + 1:header.index("decreases") if "decreases" in header else None]
        calls = {t for t, n in zip(ens, ens[1:]) if n == "(" and t.isidentifier()}
        if not (set(params).intersection(ens) or calls - {"true", "false", "as"}):
            raise ValueError(f"E_AV_SPEC_DRIFT: non-relational ensures in {name}")
        clauses[name] = dict(params=params, requires=req, ensures=ens, spec_hash=_sha(" ".join(tokens[left:i])))
        declarations.extend(tokens[start:i])
        start = _end(tokens, i)
    return clauses, _sha(" ".join(declarations + tokens[start:])), names

_ANY, _COVER, _ASSERT = map(re.compile, (r"\bkani :: any (?:\(|:: <)", r"\bkani :: cover ! \( [^,)]",
                                        r"\bassert(?:_eq|_ne)? ! \( [^,)]"))
def _kani_hash(index, name):
    tokens, spans, has_stub = index
    i, opening, end = _rust_body(spans, name)
    # Ignore separators nested inside attributes when finding the item boundary.
    start, depth = i, 0
    while start and (depth or tokens[start - 1] not in (";", "}")):
        start -= 1
        depth += (tokens[start] == "]") - (tokens[start] == "[")
    code = " ".join(body := tokens[opening:end])
    if has_stub or "kani :: proof" not in " ".join(tokens[start:i]):
        raise ValueError(f"E_AV_SPEC_DRIFT: missing proof or stub in {name}")
    if not _ANY.search(code) or not _COVER.search(code):
        raise ValueError(f"E_AV_SPEC_DRIFT: missing symbolic input or cover in {name}")
    implicit = (name == "ring_record_header_panic_free" and "parse_ring_record_header (" in code
                and {"is_ok", "is_err"} <= set(body))
    if not implicit and not _ASSERT.search(code):
        raise ValueError(f"E_AV_SPEC_DRIFT: missing assertion in {name}")
    return _sha(" ".join(tokens[start:end]))

def _tla_index(source):
    text = a.strip_tla_comments(source)
    matches = list(_TLA_DEF.finditer(text))
    formulas, all_toks = {}, _TLA_TOKEN.findall(text, 0, matches[0].start() if matches else len(text))
    for m, end in zip(matches, [m.start() for m in matches[1:]] + [len(text)]):
        all_toks.extend(_TLA_TOKEN.findall(text, m.start(), m.end()))
        body = _TLA_TOKEN.findall(text, m.end(), end)
        all_toks.extend(body)
        if m[1]:
            if not body or m[1] in formulas:
                raise ValueError(f"empty or ambiguous TLA formula {m[1]}")
            formulas[m[1]] = _sha(" ".join(body))
    return formulas, _sha(" ".join(all_toks))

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

_PY_TOK = re.compile(r"""(?:#[^\n]*+|\\\n|(\n[ \t]*+|[a-zA-Z0-9_]++(?!['"])|[()[\]{},.;]|[:=+-](?!=|>)"""
    r"|(?i:r[bft]?|[bft]r?|u)?+(?:"
    r'"""(?:[^"\\]++|\\.|"(?:(?!"")|(?=""")))*+"""|"(?:[^"\\\n]++|\\.)*+"'
    r"|'''(?:[^'\\]++|\\.|'(?:(?!'')|(?=''')))*+'''|'(?:[^'\\\n]++|\\.)*+')"
    r"|[a-zA-Z0-9_]++|\*\*=?|//=?|<<=?|>>=?|->|[-+*/%@&|^!=<>:]=|\S))[ \t]*+", re.S | re.ASCII)
_DOC = re.compile(r"""[rRuU]?['"]""").match

def _py_hash_lines(line_slice):
    levels, out, doc = [line_slice[0][0] if line_slice else 0], [], True
    for indent, toks in line_slice:
        if doc and all(map(_DOC, toks)):
            doc = False
            continue
        doc = toks[-1] == ":" and (toks[0] in ("def", "class") or toks[:2] == ["async", "def"])
        while indent < levels[-1]:
            levels.pop()
            out.append("DEDENT")
        if indent > levels[-1]:
            levels.append(indent)
            out.append("INDENT")
        out.extend(toks)
        out.append("\n")
    return _sha("\0".join(out))

class _PythonIndex(dict):
    """Replace each logical line span with its digest on first use."""
    def __getitem__(self, name):
        span = super().__getitem__(name)
        if span is None:
            raise ValueError("ambiguous Python symbol")
        if isinstance(span, tuple):
            self[name] = span = _py_hash_lines(self.lines[slice(*span)])
        return span
    def collect(self, i, end, prefix=""):
        while i < end:
            start = i
            while self.lines[i][1][0] == "@":
                i += 1
            level, header = self.lines[i]
            block = i = i + 1
            while i < end and self.lines[i][0] > level:
                i += 1
            if header[0] == "class" and not prefix:
                self.collect(block, i, header[1] + ".")
            if header[0] == "def" or header[:2] == ["async", "def"]:
                name = prefix + header[1 + (header[0] == "async")]
                self[name] = None if name in self else (start, i)

def _py_index(source):
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    index, lines, toks, indent, depth = _PythonIndex(), [], [], 0, 0
    for t in filter(None, _PY_TOK.findall("\n" + source + "\n")):
        if t[0] != "\n":
            toks.append(t)
            if t in "()[]{}":
                depth += 1 if t in "([{" else -1
        elif not depth:
            if toks:
                lines.append((indent, toks))
            indent, toks = len(t.expandtabs(8)) - 1, []
    index.lines = lines
    if depth:
        raise ValueError("unbalanced Python delimiters")
    index.collect(0, len(lines))
    return index, _py_hash_lines(lines)

RING, PROOFS = "native/crates/csl-ring-verus/src/ring_state.rs", "verification/verus/src/ring_proofs.rs"
TLA, CONFIG = "verification/tla/LeaseCommitPoint.tla", "verification/tla/LeaseCommitPoint.cfg"
MANIFEST, BRIDGE = "verification/kani/Cargo.toml", "verification/tla/transpec_bridge.md"
PYTHON = ["core/recursion_core/" + p for p in ("plugin_host/shm_ring.py", "plugin_host/ring_lease.py", "workspace/replay.py")]
_ACTIONS = "Acquire Write Commit Deliver Abort Pin Unpin Advance Retire Reclaim Crash Recover".split()
_PROPERTIES = "CommitPoint NoSeqReissue CommittedDurable CrashRecoveryLiveness CommittedEventuallyDelivered".split()

def _rows(source):
    return [[c.strip().strip(chr(96)) for c in row.strip("|").split("|")] for row in source.splitlines()
            if row.startswith("|") and not row.startswith(("| TLA ", "| ---"))]

def check_transpec_bridge(bridge_path, repo_root, *, require_native=False, catalog=None, indexes=None, proofs=None):
    rust = repo_root / RING
    try:
        if catalog is None:
            catalog = json.loads((repo_root / "verification/anti_vacuity/mutants_catalog.json").read_bytes())
        if proofs is None:
            proofs = {p: _index(p, (repo_root / p).read_text("utf-8")) for p in (TLA, PROOFS)}
        if indexes is None:
            files = [*PYTHON, RING] if rust.exists() else PYTHON
            indexes = {p: _index(p, (repo_root / p).read_text("utf-8"))[0] for p in files}
        native = indexes.get(RING)
        if native is None and require_native:
            return [SurfaceViolation("E_AV_STALE_BINDING", "bridge", a._path(rust), "missing native source")]
        rows = _rows(bridge_path.read_text("utf-8"))
        if sorted(row[0] for row in rows) != sorted(_ACTIONS + _PROPERTIES):
            raise ValueError("bridge inventory changed")
        actual, methods_seen = {}, set()
        for action, target, proof, methods, symbols in rows:
            if action not in proofs[TLA][0] or proof not in proofs[PROOFS][2] or target not in ("PT-01", "PT-02"):
                raise ValueError(f"invalid bridge row {action}")
            for symbol in re.split(r",\s*", symbols):
                actual[symbol], = [indexes[p][symbol] for p in PYTHON if symbol in indexes[p]]
            methods_seen.update(re.split(r",\s*", methods))
        if native is not None:
            rust_actual = {m: _sha(" ".join(_rust_body(native, m))) for m in methods_seen}
            if rust_actual != catalog["bridge_rust_hashes"]:
                raise ValueError("bridge Rust body changed")
        if actual != catalog["bridge_python_hashes"] or _sha(json.dumps(rows)) != catalog["bridge_rows_hash"]:
            raise ValueError("bridge mapping or Python body changed")
    except (OSError, ValueError, SyntaxError, LookupError) as exc:
        return [SurfaceViolation("E_AV_SPEC_DRIFT", "bridge", a._path(bridge_path), str(exc))]
    return []

@functools.lru_cache(maxsize=32)  # Key by path and full source, including for same-size edits in overlays.
def _index(path, source):
    if path.endswith(".toml"):
        return {}, _sha(source)
    if not path.endswith(".rs"):
        return _tla_index(source) if path.endswith((".tla", ".cfg")) else _py_index(source)
    tokens = normalize_rust_tokens(source)
    if "/verus/" in path:
        return _verus_index(tokens)
    joined, kani = " ".join(tokens), "/kani/" in path
    bodies = _rust_bodies(tokens, spans=kani)
    return ((tokens, bodies, "kani :: stub" in joined) if kani else bodies), _sha(joined)

def extract_rust_fn_body_hash(source: str, symbol: str) -> str:
    return _sha(" ".join(_rust_body(normalize_rust_tokens(source), symbol)))
def extract_verus_spec_clause(source: str, fn_name: str) -> dict:
    return _verus_index(normalize_rust_tokens(source))[0][fn_name]
def extract_verus_specs_hash(source: str) -> str:
    return _verus_index(normalize_rust_tokens(source))[1]
def extract_kani_harness_spec_hash(source: str, harness_name: str) -> str:
    tokens = normalize_rust_tokens(source)
    return _kani_hash((tokens, _rust_bodies(tokens, spans=True), "kani :: stub" in " ".join(tokens)), harness_name)
def extract_tla_formula_hash(source: str, symbol: str) -> str:
    return _tla_index(source)[0][symbol]
def extract_python_symbol_hash(source: str, symbol: str) -> str:
    return _py_index(source)[0][symbol]
def _prod_module_hash(path, source):
    return _sha(" ".join(source)) if isinstance(source, list) else _index(path, source)[1]

def check_spec(binding, source, *, index=None):
    path, target = binding["proof_file"], binding["target_id"]
    try:
        items, digest = (index or _index(path, source))[:2]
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

@functools.lru_cache(maxsize=4)
def _cargo_packages(source):
    return tomllib.loads(source)["package"]
def check_cargo_pins(source, pins):
    if not isinstance(pins, dict) or not {"libc", "lz4_flex"} <= pins.keys():
        raise ValueError("incomplete Cargo pins")
    packages = _cargo_packages(source)
    for name, pin in pins.items():
        found = [{k: p[k] for k in ("version", "checksum")} for p in packages if p["name"] == name]
        if found != [pin]:
            raise ValueError(f"missing, duplicate or changed Cargo pin for {name}")

def bind_all(catalog, repo_root, *, require_native=False):
    started = time.perf_counter()
    errors, times, proofs, indexes, deferred = [], {}, {}, {}, []
    bindings = catalog["bindings"]
    modules, production = ({b[k] for b in bindings} for k in ("proof_file", "prod_file"))
    full = "schema" in catalog or "module_spec_hashes" in catalog
    if full:
        modules.update((MANIFEST, CONFIG), catalog.get("module_spec_hashes", {}))
        modules.update(p.relative_to(repo_root).as_posix() for p in (repo_root / "verification/kani/src").rglob("*.rs"))
        production.update(PYTHON, catalog.get("prod_module_hashes", {}))
        if "cargo_lock_pins" in catalog:
            production.add("native/Cargo.lock")
    for path in sorted(modules | production):
        proof = path in modules
        try:
            source = (repo_root / path).read_text("utf-8")
            if path == "native/Cargo.lock":
                check_cargo_pins(source, catalog["cargo_lock_pins"])
            elif proof:
                proofs[path] = _index(path, source)
                if full and proofs[path][1] != catalog["module_spec_hashes"][path]:
                    raise ValueError("module contract changed")
            else:
                indexes[path], digest = _index(path, source)
                if full and "prod_module_hashes" in catalog and digest != catalog["prod_module_hashes"].get(path):
                    raise ValueError("production module changed")
        except (OSError, ValueError, LookupError, TypeError) as exc:
            if isinstance(exc, FileNotFoundError) and not require_native and path.startswith("native/") and not proof:
                deferred.append(path)
            elif full or proof or not isinstance(exc, FileNotFoundError):
                errors.append(SurfaceViolation("E_AV_SPEC_DRIFT" if proof else "E_AV_STALE_BINDING", "B", path, str(exc)))
    if full:
        errors.extend(check_transpec_bridge(repo_root / BRIDGE, repo_root, require_native=require_native,
                                            catalog=catalog, indexes=indexes, proofs=proofs))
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
                actual = _sha(" ".join(_rust_body(items, symbol))) if prod.endswith(".rs") else items[symbol]
                if actual != expected.lower():
                    raise ValueError("production body hash changed")
        except (ValueError, TypeError, LookupError) as exc:
            errors.append(SurfaceViolation("E_AV_STALE_BINDING", "B", prod, f"{target}: {exc}"))
        times[target] = (time.perf_counter() - before) * 1000
    p95 = sorted(times.values())[(95 * len(times) - 1) // 100] if times else float("inf")
    total = (time.perf_counter() - started) * 1000
    return SurfaceBResult(not errors, errors, dict(per_binding_ms=times, index_ms=index_ms, total_ms=total, p95_ms=p95,
                          deferred_native=bool(deferred), deferred_files=deferred))
