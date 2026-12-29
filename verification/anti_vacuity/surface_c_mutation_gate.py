"""Score the locked mutant inventory and exercise portable negative controls."""
import ast, os, re, shutil, subprocess, sys, tempfile
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType, SimpleNamespace

if __package__:
    from . import surface_a_anticheat as a, surface_b_ast_binder as b
else:
    import surface_a_anticheat as a, surface_b_ast_binder as b
    sys.path.insert(0, str(a.ROOT))

from verification.tla import specular_trace_driver as driver

SurfaceViolation = a.SurfaceViolation
_TARGETS = [f"P{kind}-{i:02d}" for kind, count in (("V", 8), ("K", 5), ("T", 2)) for i in range(1, count + 1)]
_SEEDS = {f"M-{i:02d}": name for i, name in enumerate(_TARGETS + ["all"], 1)}
_GENERATED = {f"G-{i + 1:02d}": (t, i // len(_TARGETS)) for i, t in enumerate(_TARGETS * 2)}
_P1 = {"PK-02", "PK-05", "PT-02"}

@dataclass
class SurfaceCResult:
    ok: bool; violations: list[SurfaceViolation]; metrics: dict

def _floor(where, reason): return SurfaceViolation("E_AV_KILL_FLOOR", "C", where, reason)
def _priority(target): return "P1" if target in _P1 else "P0"
def _id(row): return row.get("id", row.get("mutant_id"))
def _killed(row):
    code, ev = row.get("exit_code"), row.get("evidence")
    return row.get("status") == "killed" and type(code) is int and code != 0 and not row.get("compile_error") and isinstance(ev, str) and bool(ev.strip())

def apply_mutant_patch(source: str, patch: dict) -> str:
    old, new = (patch.get(k) if isinstance(patch, dict) else None for k in ("old", "new"))
    if not all(isinstance(s, str) and s.strip() for s in (old, new)) or old == new or source.count(old) != 1:
        raise ValueError("E_AV_MUTANT_COMPILE_ERROR: expected a unique, nonempty replacement")
    return source.replace(old, new, 1)

def _validate_seeds(catalog):
    errors, seen = [], set()
    bindings = {b["target_id"]: b for b in catalog["bindings"]}
    if set(bindings) != set(_TARGETS) or len(catalog["bindings"]) != len(_TARGETS):
        errors.append(_floor("bindings", "expected one binding per target"))
    seeds = catalog.get("seeded")
    for seed in seeds if isinstance(seeds, list) else []:
        mid = seed.get("id") if isinstance(seed, dict) else None
        if not isinstance(mid, str) or mid not in _SEEDS or mid in seen:
            errors.append(_floor(str(mid), "unknown or duplicate seed")); continue
        seen.add(mid)
        target = _SEEDS[mid]
        path = (bindings.get("PV-06", {}).get("proof_file") if target == "all" else bindings.get(target, {}).get("prod_file"))
        if (seed.get("target_id") != target or seed.get("priority") != _priority(target)
                or seed.get("expect") != ("refinement_fail" if mid < "M-09" else "verify_fail")
                or path != seed.get("file")
                or not all(isinstance(seed.get(k), str) and seed[k].strip() for k in ("file", "invariant", "mutation"))
                or not path.startswith(("verification/", "core/recursion_core/", "native/crates/")) or ".." in Path(path).parts):
            errors.append(_floor(mid, "invalid seeded mutant"))
        try:
            patch = seed.get("patch")
            apply_mutant_patch(patch.get("old") if isinstance(patch, dict) else "", patch)
        except ValueError as exc:
            errors.extend([SurfaceViolation("E_AV_MUTANT_COMPILE_ERROR", "C", mid, str(exc)), _floor(mid, "invalid patch")])
    for mid in sorted(_SEEDS.keys() - seen):
        errors.extend([SurfaceViolation("E_AV_SEEDED_SURVIVOR", "C", mid, "missing seed"), _floor(mid, "missing seed")])
    return errors

def _score_seeds(expected, results, errors):
    killed, survivors = [], []
    for mid in expected:
        rows = [row for row in results if isinstance(row, dict) and _id(row) == mid]
        row = rows[0] if len(rows) == 1 else {}
        if any(r.get("compile_error") or r.get("status") == "compile_error" for r in rows):
            errors.append(SurfaceViolation("E_AV_MUTANT_COMPILE_ERROR", "C", mid, str(row.get("evidence"))))
        elif _killed(row): killed.append(mid); continue
        else: errors.append(SurfaceViolation("E_AV_SEEDED_SURVIVOR", "C", mid, "missing decisive kill"))
        survivors.append(mid)
    if survivors: errors.append(_floor("seeded", f"only {len(killed)} of {len(expected)} killed"))
    return SurfaceCResult(not errors, errors, dict(killed=killed, survivors=survivors, kill_rate=len(killed) / len(expected), total=len(expected)))

def evaluate_seeded_results(catalog, results):
    errors = _validate_seeds(catalog)
    if any(not isinstance(row, dict) or _id(row) not in _SEEDS for row in results):
        errors.append(_floor("seeded", "unexpected result row"))
    return _score_seeds(_SEEDS, results, errors)

def _equivalents(config, errors):
    allowed = set()
    for item in config.get("equivalent_allowlist", []):
        if isinstance(item, dict):
            reason, mid = item.get("audit_rationale") or item.get("rationale") or item.get("reason"), _id(item)
            if isinstance(reason, str) and reason.strip() and isinstance(mid, str) and mid in _GENERATED and mid not in allowed:
                allowed.add(mid); continue
        errors.append(_floor("equivalent_allowlist", "each exemption needs a unique generated ID and audit rationale"))
    return allowed

def evaluate_generated_results(catalog: dict, results: list[dict]) -> SurfaceCResult:
    config = catalog["generated"]
    errors, seen, totals = [], set(), {}
    allowed = _equivalents(config, errors)
    expected = {mid: target for mid, (target, _) in _GENERATED.items()}
    if not isinstance(results, list):
        errors.append(_floor("generated", "expected a list of generated results")); results = []
    for row in results:
        if not isinstance(row, dict): errors.append(_floor("generated", "invalid result row")); continue
        mid = _id(row)
        if not isinstance(mid, str) or mid not in expected or mid in seen:
            errors.append(_floor(str(mid), "unknown or duplicate generated ID")); continue
        seen.add(mid)
        target = row.get("target_id")
        if (not isinstance(target, str) or target != expected[mid]
                or row.get("priority", _priority(target)) != _priority(target)
                or not isinstance(row.get("compile_error", False), bool)
                or row.get("status") not in ("killed", "survived", "compile_error")):
            errors.append(_floor(mid, "invalid generated target, priority, compile_error or status"))
        elif mid not in allowed:
            totals.setdefault(target, []).append(bool(_killed(row)))
    if missing := sorted(expected.keys() - seen):
        errors.append(_floor("generated", f"missing generated IDs: {', '.join(missing)}"))
    for target in sorted(set(_TARGETS) - set(totals)):
        errors.append(_floor(target, "missing generated mutant for target"))
    rates = {key: sum(group) / len(group) for key, group in totals.items()}
    for target, rate in rates.items():
        priority = _priority(target)
        minimum = 1.0 if priority == "P0" else max(0.60, config["p1_floor"])
        if rate < minimum: errors.append(_floor(target, f"{priority} kill rate {rate:.3f} below {minimum}"))
    count, killed = sum(map(len, totals.values())), sum(sum(group) for group in totals.values())
    aggregate = killed / count if count else 0.0
    if count and aggregate < max(0.75, config["aggregate_floor"]):
        errors.append(_floor("aggregate", f"generated kill rate {aggregate:.3f}"))
    return SurfaceCResult(not errors, errors, dict(total=count, killed=killed, aggregate_rate=aggregate, per_target=rates, excluded=len(results) - count))

def _portable(mid, source, catalog, tla_jar=None):
    if mid == "M-16":
        binding = next(b for b in catalog["bindings"] if b["target_id"] == "PV-06")
        violations = a.forbidden_in_source(binding["proof_file"], source) + b.check_spec(binding, source)
        return sorted({v.code for v in violations})
    shm, _, replay = driver._runtime()
    target = _SEEDS.get(mid) or _GENERATED[mid][0]
    module = shm if target == "PT-01" else replay
    patched = ModuleType(module.__name__)
    exec(compile(source, module.__file__, "exec"), vars(patched))
    if module is shm:
        patched._native, patched.ExecutionMode = SimpleNamespace(probe=lambda: None), shm.ExecutionMode
        options = dict(ring_cls=patched.ShmRing)
    else:
        # The driver's ledger substitutions are scoped to the live replay module.
        patched.ResumeToken = replay.ResumeToken
        patched.locked_ledger = lambda *a, **kw: replay.locked_ledger(*a, **kw)
        patched.publish_ledger = lambda *a, **kw: replay.publish_ledger(*a, **kw)
        options = dict(resume_gate_cls=patched.ConsumeOnceResumeGate)
    try:
        trace = driver.record_live_shm_ring_trace(**options)
    except driver.TraceValidationError as exc:
        # Driver-level refusal (e.g. PT-02 resume gate) aborts before emitting a violating trace.
        return [exc.code]
    py_err = tlc_err = None
    try: driver.validate_trace_python(trace)
    except driver.TraceValidationError as exc: py_err = (exc.code, exc.step)
    if tla_jar is not None:
        try: driver.validate_traces_tlc([trace], tla_jar=tla_jar)
        except driver.TraceValidationError as exc: tlc_err = (exc.code, exc.step)
        if py_err != tlc_err: raise RuntimeError(f"engine disagreement: python={py_err!r}, tlc={tlc_err!r}")
    return [py_err[0]] if py_err else []

def _portable_result(mid, original, changed, catalog, tla_jar=None):
    if _portable(mid, original, catalog, tla_jar): raise ValueError("unmutated control failed")
    codes = _portable(mid, changed, catalog, tla_jar)
    expected = ["E_AV_FORBIDDEN_TOKEN", "E_AV_SPEC_DRIFT"] if mid == "M-16" else ["E_AV_TRACE_REJECT"]
    ok = codes == expected
    return dict(id=mid, status="killed" if ok else "survived", exit_code=int(ok), evidence=" ".join(codes))

def run_static_mutation_checks(catalog, repo_root):
    errors, rows = _validate_seeds(catalog), []
    if catalog.get("schema") != "csl.anti-vacuity-catalog/v1" or catalog.get("version") != 1:
        errors.append(_floor("catalog", "wrong schema or version"))
    config = catalog["generated"]
    _equivalents(config, errors)
    if config.get("tool") != "deterministic-rust-python-mutator": errors.append(_floor("generated", "unlocked generator"))
    for key, floor in (("p0_floor", 1.0), ("p1_floor", 0.60), ("aggregate_floor", 0.75)):
        if config.get(key) != floor: errors.append(_floor(key, "unexpected floor"))
    if not errors:
        for seed in catalog["seeded"]:
            mid, path = seed["id"], repo_root / seed["file"]
            if mid < "M-14" and not path.exists(): continue
            try:
                original = path.read_text("utf-8")
                changed = apply_mutant_patch(original, seed["patch"])
                if mid >= "M-14": rows.append(_portable_result(mid, original, changed, catalog))
            except (OSError, ValueError, SyntaxError, RuntimeError, LookupError) as exc:
                errors.extend([SurfaceViolation("E_AV_MUTANT_COMPILE_ERROR", "C", mid, str(exc)), _floor(mid, "patch failed")])
    result = _score_seeds(("M-14", "M-15", "M-16"), rows, errors)
    result.metrics.update(seeded_count=len(_SEEDS), evidence={r["id"]: r["evidence"].split() for r in rows})
    return result

RUSTC = ["rustc", "+1.100.1", "--edition=2021", "--crate-type=lib", "--crate-name", "csl_ring_verus",
         "native/crates/csl-ring-verus/src/lib.rs", "-o", "libcsl_ring_verus.rlib"]
VERUS = ["verus", "--compile", "--test", "--no-cheating", "--time-expanded", "--extern",
         "csl_ring_verus=libcsl_ring_verus.rlib", "verification/verus/src/ring_proofs.rs", "-o", "refinements"]
MANIFEST = ["--manifest-path", "verification/kani/Cargo.toml"]
def stage_lock(root):
    lock = root / "native/Cargo.lock"
    if lock.is_file(): shutil.copyfile(lock, root / "verification/kani/Cargo.lock")

def _native_result(seed, root):
    mid, target = seed["id"], seed["target_id"]
    refinement, generated = target.startswith("PV-"), mid.startswith("G-")
    cargo = ["cargo", "+1.100.1"]
    tests = [*cargo, "test", *MANIFEST, "--lib", "--offline"]
    def run(argv, **extra):
        return subprocess.run(argv, cwd=root, timeout=900, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              encoding="utf-8", errors="replace", env=dict(os.environ, CARGO_NET_OFFLINE="true",
                              CARGO_TARGET_DIR=str(root / "target"), **extra))
    check = [*tests, "--no-run"] if generated else [*cargo, "check", *MANIFEST, "--offline"]
    for argv in ([RUSTC, VERUS] if refinement else [check]):
        proc = run(argv)
        if proc.returncode:
            return dict(id=mid, status="compile_error", compile_error=True, exit_code=proc.returncode, evidence=proc.stdout[-800:])
    if refinement or generated:
        proc = run([str(root / "refinements"), f"refine_pv{target[-2:]}_"] if refinement else tests)
        pattern = r"test result: FAILED\. .*? [1-9]\d* failed" if re.search(r"assertion\b.*failed|panicked at ", proc.stdout) else None
    elif mid < "M-13":
        proc = run(["cargo", "kani", *MANIFEST, "--harness", seed["harness"], "--solver", "cadical"])
        pattern = r"VERIFICATION:-\s*FAILED"
    else:
        proc = run(["cargo", "+nightly-2026-12-22", "miri", "test", *MANIFEST, "--lib", "--offline"], MIRIFLAGS="-Zmiri-tree-borrows")
        pattern = r"error: Undefined Behavior|test result: FAILED"
    match = pattern and re.search(pattern, proc.stdout)
    if proc.returncode and not match and re.search(r"could not compile|error\[E\d+\]", proc.stdout):
        return dict(id=mid, status="compile_error", compile_error=True, exit_code=proc.returncode, evidence=proc.stdout[-800:])
    killed = proc.returncode and match and not a._INCOMPLETE.search(proc.stdout)
    return dict(id=mid, status="killed" if killed else "survived", exit_code=proc.returncode,
                evidence=match[0] if match else proc.stdout[-800:])

# First matching token in the bound body or its named implementation helper.
_OPERATORS = {
    "PV-01": (("has_tag", "!has_tag"), ("payload_bytes", "payload_bytes.saturating_add(1)")),
    "PV-02": (("seq", "seq.saturating_add(1)"), ("1", "0", "RingState::publish")),
    "PV-03": (("==", "!="), ("&&", "||")),
    "PV-04": (("meet", "join"), ("intersection", "difference", "CapSet::meet")),
    "PV-05": (("if", "if !"), ("true", "false")),
    "PV-06": (("==", "!=", "EscrowLedger::forfeit_interrupted"), ("0", "interrupted", "EscrowLedger::forfeit_interrupted")),
    "PV-07": (("<", "<=", "EscrowToken::release"), ("||", "&&", "EscrowToken::release")),
    "PV-08": (("!=", "=="), ("MAX_FRAME_BYTES", "MAX_FRAME_BYTES - 1")),
    "PK-01": (("mid", "mid.saturating_add(1)"), ("ok_or", "map(|(l, r)| (r, l)).ok_or")),
    "PK-02": (("if", "if !"), ("LEASE_MAGIC", "IPC_MAGIC")),
    "PK-03": (("!=", "=="), ("max_out", "max_out.saturating_sub(1)")),
    "PK-04": ((">", ">="), ("checked_add", "checked_sub")),
    "PK-05": (("||", "&&"), ("0", "1")),
}

def _generate(binding, source, variant=0):
    target, symbol = binding["target_id"], binding["prod_symbol"]
    if target.startswith("PT-"):
        method = b._python_symbols(source)[symbol]
        if target == "PT-01":
            guards, (op, edit) = ast.walk(method), ((ast.Gt, ast.LtE), (ast.Eq, ast.NotEq))[variant]
        else:
            guards = (n.test for n in ast.walk(method) if isinstance(n, ast.If))
            op, edit = ((ast.Lt, ast.LtE), (ast.In, ast.Eq))[variant]
        guard, = [n for n in guards if isinstance(n, ast.Compare) and isinstance(n.ops[0], op)]
        old = ast.get_source_segment(source, guard)
        guard.ops[0] = edit()
        return apply_mutant_patch(source, dict(old=old, new=ast.unparse(guard)))
    op, edit, *helper = _OPERATORS[target][variant]
    spans = list(b._TOKEN.finditer(a._mask(source)))
    tokens = [m[1] for m in spans]
    body = b._rust_body(tokens, helper[0] if helper else symbol)
    start, = [i for i, token in enumerate(tokens) if token == "{" and tokens[i:i + len(body)] == body]
    match = spans[start + body.index(op)]
    return source[:match.start(1)] + edit + source[match.end(1):]

def _sweep(catalog, repo_root, scratch, generated, tla_jar=None):
    errors, rows = _validate_seeds(catalog), []
    if errors: return SurfaceCResult(False, errors, dict(rows=[]))
    bindings, seen = {r["target_id"]: r for r in catalog["bindings"]}, set()
    mutants = [dict(id=mid, target_id=t, file=bindings[t]["prod_file"], variant=v)
               for mid, (t, v) in _GENERATED.items()] if generated else catalog["seeded"]
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        root = Path(tmp).resolve()
        for folder in ("native", "verification", "core/recursion_core"):
            shutil.copytree(repo_root / folder, root / folder, ignore=shutil.ignore_patterns("target", "__pycache__"))
        stage_lock(root)
        for mutant in mutants:
            mid, target, path = mutant["id"], mutant["target_id"], root / mutant["file"]
            try:
                original = path.read_text("utf-8")
                if generated:
                    changed = _generate(bindings[target], original, mutant["variant"])
                    if changed == original or changed in seen or any(changed == apply_mutant_patch(original, s["patch"])
                            for s in catalog["seeded"] if s["file"] == mutant["file"]):
                        raise ValueError("duplicate or ineffective generated edit")
                    seen.add(changed)
                else:
                    changed = apply_mutant_patch(original, mutant["patch"])
                if target.startswith("PT-") or target == "all":
                    row = _portable_result(mid, original, changed, catalog, tla_jar)
                else:
                    try:
                        path.write_text(changed, encoding="utf-8", newline="\n")
                        row = _native_result(mutant, root)
                    finally:
                        path.write_text(original, encoding="utf-8", newline="\n")
            except (OSError, ValueError, SyntaxError, RuntimeError, LookupError, subprocess.SubprocessError) as exc:
                row = dict(id=mid, status="compile_error", compile_error=True, exit_code=1, evidence=str(exc))
            rows.append(dict(target_id=target, priority=_priority(target), compile_error=False) | row)
    result = (evaluate_generated_results if generated else evaluate_seeded_results)(catalog, rows)
    result.metrics["rows"] = rows
    return result

def run_live_seeded_mutations(catalog, repo_root, *, tla_jar=None, scratch=None): return _sweep(catalog, repo_root, scratch, False, tla_jar)
def run_live_generated_mutations(catalog, repo_root, *, tla_jar=None, scratch=None) -> SurfaceCResult: return _sweep(catalog, repo_root, scratch, True, tla_jar)
