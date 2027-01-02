"""Run static or live verification. Git roles query ROOT, while --repo-root
scopes files and verifiers. Supply W31B_MUTATION_RESULTS or --run-mutations for live evidence.
"""
import argparse, hashlib, json, math, os, re, shutil, stat, subprocess, sys, tempfile
from dataclasses import asdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if not __package__: sys.path.insert(0, str(ROOT))

from verification.anti_vacuity import surface_a_anticheat as a
from verification.anti_vacuity import surface_b_ast_binder as b
from verification.anti_vacuity import surface_c_mutation_gate as c

SurfaceViolation = a.SurfaceViolation
SPEC = ("verification/", "tests/verification/", ".github/workflows/wave3a-w31b-formal.yml")
SURFACES = ("surface_a_anticheat.py", "surface_b_ast_binder.py", "surface_c_mutation_gate.py")
SIZE_LIMIT = 1 << 24
_PATH = re.compile(r"(?:verification|native|core)(?:/(?!\.\.?(?:/|$))[A-Za-z0-9_.-]+)+")
def _digest(path, *, text=False):
    data = path.read_bytes()
    return hashlib.sha256(data.replace(b"\r\n", b"\n") if text else data).hexdigest()
def _read(path):
    if not stat.S_ISREG(os.lstat(path).st_mode): raise ValueError(f"{path.name} is not a regular file")
    with open(path, "rb") as stream: data = stream.read(SIZE_LIMIT + 1)
    if len(data) > SIZE_LIMIT: raise ValueError(f"{path.name} is too large")
    return data.decode("utf-8")
def _strict_json(text, what):
    """Refuse what json.loads accepts silently: a repeated key (the last wins), NaN, Infinity and 1e999."""
    def pairs(items):
        if len(found := dict(items)) != len(items): raise ValueError(f"duplicate key in {what}")
        return found
    def number(token):
        if not math.isfinite(value := float(token)): raise ValueError(f"non-finite number in {what}")
        return value
    try: result = json.loads(text, object_pairs_hook=pairs, parse_float=number, parse_constant=number)
    except RecursionError: raise ValueError(f"{what} is nested too deeply") from None
    if not isinstance(result, dict): raise ValueError(f"expected an object in {what}")
    return result
def _tree_errors(catalog, repo_root):
    """Name unsafe paths, links and special files before a surface follows or blocks on one."""
    names = {name for key in ("surface_digests", "module_spec_hashes", "prod_module_hashes") for name in catalog.get(key, {})}
    names.update(row[k] for key in ("bindings", "seeded") for row in catalog.get(key, []) for k in ("proof_file", "prod_file", "file") if k in row)
    bad = [str(name) for name in names if not (isinstance(name, str) and _PATH.fullmatch(name))]
    paths, seen = {"verification", *b.PYTHON, *names.difference(bad)}, {""}
    while not bad and paths:
        seen.add(rel := paths.pop())
        path, parts = repo_root / rel, rel.split("/")
        if parts[2:] == ["target"] or parts[-1] == "__pycache__" or not os.path.lexists(path): continue  # Surfaces report a missing file.
        regular, folder = (kind(os.lstat(path).st_mode) for kind in (stat.S_ISREG, stat.S_ISDIR))
        if path.is_symlink() or path.is_junction() or not (regular or folder): bad.append(rel)
        paths.update({"/".join(parts[:-1])} - seen, (f"{rel}/{n}" for n in (os.listdir(path) if folder and not bad and parts[0] == "verification" else ())))
    return [SurfaceViolation("E_AV_STALE_BINDING", "runner", rel, "unsafe path, link or special file") for rel in sorted(bad)]
def _budget_errors(budgets):
    limits = budgets["timeout_s"] | {k: v["timeout_s"] for k, v in budgets["tla"].items()} | dict(verus_rlimit_baseline=budgets["verus_rlimit_baseline"])
    bad = [k for k, v in limits.items() if type(v) is not int or v <= 0 or (v > 3600 and k != "verus_rlimit_baseline")]
    if type(drift := budgets["max_rlimit_drift"]) is not float or not 0 <= drift <= 0.10: bad.append("max_rlimit_drift")
    return [SurfaceViolation("E_AV_BUDGET_INFLATED", "A3", key, "invalid or inflated limit") for key in bad]
def check_commit_role_separation(commits, *, spec_freeze_sha=None, require_signed=False):
    errors, principals, frozen = [], {}, False
    for commit in commits:
        sha = commit["sha"]
        paths = [p.replace("\\", "/") for p in commit["files"]]
        spec = any(p.startswith(SPEC) for p in paths)
        impl = any(p.startswith("native/crates/") or p in (*b.PYTHON, "native/Cargo.toml", "native/Cargo.lock") for p in paths)
        after = commit.get("after_freeze", frozen)
        frozen |= sha == spec_freeze_sha
        if not (spec or impl): continue
        author = re.sub(r"^.*<([^>]+)>$", r"\1", commit["author"].strip().casefold())
        role = "specifier" if spec else "implementer"
        body = commit["message"].replace("\r\n", "\n").partition("\n\n")[2].rstrip()
        trailer = commit.get("trailers", body.rpartition("\n\n")[2]) if body else ""
        labels = re.findall(r"^CSL-Role:[ \t]*(.*)$", trailer, re.M)
        if spec and impl: reason = "mixed specification and implementation"
        elif labels != [role] or not all(re.match(r"^[\w-]+:", line) for line in trailer.splitlines()): reason = f"expected CSL-Role: {role}"
        elif spec_freeze_sha and spec and after: reason = "specification changed after freeze"
        elif require_signed and commit.get("signature", commit.get("signature_status")) != "G": reason = "missing valid signature"
        elif not author or principals.setdefault(author, role) != role: reason = "missing or shared principal"
        else: continue
        errors.append(SurfaceViolation("E_AV_ROLE", "role", sha, reason))
    if spec_freeze_sha and not frozen and not (commits and all(c.get("freeze_verified") == spec_freeze_sha for c in commits)):
        errors.append(SurfaceViolation("E_AV_ROLE", "role", spec_freeze_sha, "unverified freeze"))
    return errors
def collect_git_commits(base_ref, head_ref, repo_root, *, spec_freeze_sha=None):
    # GIT_DIR and refs/replace would show other commits than the ones under review.
    env = {k: v for k, v in os.environ.items() if not re.match("GIT_(?!CONFIG)", k, re.I)}
    def git(*args, data=None):
        return subprocess.run(["git", "--no-replace-objects", "-c", "core.longpaths=true", *args], cwd=repo_root, check=True,
                              input=data, capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env).stdout
    for ref in (base_ref, head_ref, *([] if spec_freeze_sha is None else [spec_freeze_sha])):
        if not re.fullmatch(r"(?!.*\.\.)[\w@][^\s:^]*", ref): raise ValueError(f"invalid revision {ref!r}")  # "" means HEAD: no commits.
    commits, after = [], set()
    if spec_freeze_sha:
        git("merge-base", "--is-ancestor", "--", spec_freeze_sha, head_ref)
        after = set(git("rev-list", "--end-of-options", f"{spec_freeze_sha}..{head_ref}", "--").splitlines())
    filters = ["--no-merges"] if os.getenv("GITHUB_EVENT_NAME") == "merge_group" else []
    for sha in git("rev-list", "--reverse", *filters, "--end-of-options", f"{base_ref}..{head_ref}", "--").splitlines():
        data = git("show", "--format=%aE%x00%G?%x00%B%x00", "--no-renames", "--diff-merges=first-parent", "--name-only", "-z", sha, "--")
        author, signature, message, files = data.split("\0", 3)
        trailers = git("interpret-trailers", "--parse", "--no-divider", data=message) if "\n\n" in message else ""
        commits.append(dict(sha=sha, author=author, signature=signature, message=message, trailers=trailers,
                            files=files.strip("\0\n").split("\0"), after_freeze=sha in after, freeze_verified=spec_freeze_sha))
    return commits
def _command(argv, cwd, timeout=60):
    return subprocess.run(argv, cwd=cwd, timeout=timeout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace", env=dict(os.environ, CARGO_NET_OFFLINE="true"))
def _traces(jar, repo_root):
    command = [sys.executable, "-X", "utf8", "-B", "-W", "error", str(repo_root / "verification/tla/specular_trace_driver.py"),
               "--self-test", "--count", "200", "--json"]
    process = _command(command + (["--tla-jar", str(jar)] if jar else []), repo_root, 900)
    result = _strict_json(process.stdout, "trace report")
    counts = dict(clean_traces=200, real_ring_traces=200, clean_rejected=0, injected=8, rejected=8)
    if (process.returncode or result.get("ok") is not True or any(type(result.get(k)) is not int or result[k] != n for k, n in counts.items())
            or any(result["engines"][name]["ok"] is not True for name in ("python", "tlc")[:2 if jar else 1])):
        raise ValueError(result.get("detail", "incomplete trace replay"))
    return result
def _preflight(jar, repo_root):
    missing = [tool for tool in ("rustc", "verus", "cargo", "java") if not shutil.which(tool)]
    if not jar or not jar.is_file(): missing.append("tla2tools.jar")
    if missing: return [SurfaceViolation("E_AV_TOOLCHAIN_DRIFT", "live", name, "missing prerequisite") for name in missing]
    def version(*argv, pattern=r"\b\d+\.\d+\.\d+(?:\.[a-f0-9]+)*\b"):
        process = _command(list(argv), repo_root)
        match = re.search(pattern, process.stdout)
        if process.returncode or not match: raise ValueError(f"failed version check for {argv[0]}")
        return match[0]
    verus = Path(shutil.which("verus")).resolve()
    z3 = Path(os.getenv("VERUS_Z3_PATH", str(verus.with_name("z3" + verus.suffix))))
    kani = version("cargo", "kani", "--version")
    cbmc = shutil.which("cbmc") or str(Path.home() / ".kani" / f"kani-{kani}" / "bin/cbmc")
    nightly = version("rustc", "+nightly-2026-12-22", "--print", "sysroot", pattern=r"\bnightly-\d{4}-\d\d-\d\d\b")
    version("cargo", "+nightly-2026-12-22", "miri", "--version", pattern=r"(?im)^miri\s+\d+\.\d+\.\d+")
    observed = dict(rust_nightly=nightly, verus_version=version("verus", "--version"), verus_binary_sha256=_digest(verus),
                    z3_version=version(str(z3), "--version"), z3_sha256=_digest(z3), kani_version=kani,
                    cbmc_version=version(cbmc, "--version"), tla2tools_sha256=_digest(jar),
                    java_major=version("java", "-version", pattern=r'(?<=version ")\d+'))
    return a.check_a7_toolchain_lock(repo_root / "verification/toolchains.lock.json", observed)
class _ArgumentDrift(ValueError): pass
def _live(catalog, jar, scratch, metrics, repo_root, *, run_mutations=False, write_mutations=None):
    errors, probes, budgets = [], [], catalog["budgets"]
    inv, timeouts = catalog["inventory"], budgets["timeout_s"]
    for folder in ("verification/verus", "verification/kani", "verification/tla", "native"):
        shutil.copytree(repo_root / folder, scratch / folder, ignore=shutil.ignore_patterns("target", "__pycache__"))
    c.stage_lock(scratch)
    def invoke(tool, argv, timeout, solver="", probe=False):
        locked = [arg.format(scratch=scratch, target_dir=scratch / "target", solver=solver, tla_jar=jar)
                  for arg in catalog["locked_ci_argv"][tool]]
        checks = [dict(tool=tool, actual_argv=argv, locked_argv=locked)]
        if a.check_a8_verifier_output_and_argv(inv, argv_checks=checks): raise _ArgumentDrift(f"unlocked {tool} arguments")
        result = _command(argv, scratch / "verification/tla" if tool == "tlc" else scratch, timeout)
        if not probe:
            if result.returncode: errors.append(SurfaceViolation("E_AV_COUNT_MISMATCH", "A8", tool, f"exit {result.returncode}"))
            errors.extend(a.check_a8_verifier_output_and_argv(inv, **{tool + "_output": result.stdout}))
        return result
    if _command(c.RUSTC, scratch).returncode: return [SurfaceViolation("E_AV_COUNT_MISMATCH", "live", "rustc", "native compilation failed")]
    baseline = invoke("verus", c.VERUS, sum(t for k, t in timeouts.items() if k.startswith("PV-")))
    errors.extend(a.check_rlimit_drift(baseline.stdout, budgets["verus_rlimit_baseline"], budgets["max_rlimit_drift"]))
    if errors: return errors
    tests = _command([str(scratch / "refinements")], scratch)
    if tests.returncode or "test result: ok. 8 passed; 0 failed" not in tests.stdout:
        return [SurfaceViolation("E_AV_COUNT_MISMATCH", "live", "refinements", "expected eight passing tests")]
    for entry in (b for b in catalog["bindings"] if b["target_id"].startswith("PV-")):
        target, path = entry["target_id"], scratch / entry["proof_file"]
        original = path.read_text("utf-8")
        changed = a.inject_ensures_false_source(original, entry["proof_fn"])
        path.write_text(changed, encoding="utf-8", newline="\n")
        result = invoke("verus", c.VERUS, timeouts[target], probe=True)
        path.write_text(original, encoding="utf-8", newline="\n")
        probes.append(dict(target_id=target, exit_code=result.returncode, output=result.stdout))
        if not re.search(r"postcondition .*not satisfied", result.stdout, re.I) or a._INCOMPLETE.search(result.stdout):
            errors.append(SurfaceViolation("E_AV_VACUOUS_POST", "A5", target, "no decisive postcondition failure"))
    errors.extend(a.check_a5_ensures_false_probe(probes))
    metrics["probes"] = len(probes)
    for solver in ("cadical", "kissat"):
        argv = ["cargo", "kani", *c.MANIFEST, "--target-dir", str(scratch / "target"), "--solver", solver]
        result = invoke("kani", argv, sum(t for k, t in timeouts.items() if k.startswith("PK-")), solver)
        errors.extend(a.check_a4_kani_reachability([], result.stdout))
        counts = re.findall(r"(\d+) of \d+ cover properties satisfied", result.stdout, re.I)
        if (sum(map(int, counts)) if counts else len(re.findall(r"Status:\s*SATISFIED\b", result.stdout))) != 29:
            errors.append(SurfaceViolation("E_AV_UNREACHABLE", "A4", solver, "expected 29 satisfied covers"))
    invoke("tlc", ["java", "-XX:+UseParallelGC", f"-Djava.io.tmpdir={scratch}", "-cp", str(jar), "tlc2.TLC",
                   "-workers", "auto", "-metadir", f"{scratch}/tlc-states", "-cleanup", "LeaseCommitPoint"],
           max(v["timeout_s"] for v in budgets["tla"].values()))
    if errors: return errors
    source = os.getenv("W31B_MUTATION_RESULTS")
    if run_mutations:
        seeded = c.run_live_seeded_mutations(catalog, repo_root, tla_jar=jar, scratch=scratch)
        generated = c.run_live_generated_mutations(catalog, repo_root, tla_jar=jar, scratch=scratch)
        if write_mutations:
            data = json.dumps({"seeded": seeded.metrics["rows"], "generated": generated.metrics["rows"]}, indent=2) + "\n"
            write_mutations.write_text(data, encoding="utf-8", newline="\n")
    elif source:
        evidence = _strict_json(_read(Path(source)), "mutation evidence")
        seeded = c.evaluate_seeded_results(catalog, evidence.get("seeded", []))
        generated = c.evaluate_generated_results(catalog, evidence.get("generated", []))
    else: return [SurfaceViolation("E_AV_KILL_FLOOR", "C", "live", "missing mutation evidence")]
    metrics.update(seeded=asdict(seeded), generated=asdict(generated))
    return errors + seeded.violations + generated.violations
def _report(args, report):
    repo_root = args.repo_root.resolve()
    suite = repo_root / "verification/anti_vacuity"
    catalog = _strict_json(_read(suite / "mutants_catalog.json"), "catalog")
    if errors := _tree_errors(catalog, repo_root): return report.update(violations=[asdict(v) for v in errors])
    paths = [suite / name for name in SURFACES] + [repo_root / "verification/tla/specular_trace_driver.py"]
    report["digests"] = digests = {p.relative_to(repo_root).as_posix(): _digest(p, text=True) for p in paths}
    errors = [SurfaceViolation("E_AV_TOOLCHAIN_DRIFT", "runner", name, "surface digest changed")
              for name in digests if digests[name] != catalog.get("surface_digests", {}).get(name)] + _budget_errors(catalog["budgets"])
    try: _strict_json(_read(repo_root / "verification/toolchains.lock.json"), "toolchain lock")
    except (OSError, ValueError) as exc:
        errors.append(SurfaceViolation("E_AV_TOOLCHAIN_DRIFT", "A7", "verification/toolchains.lock.json", str(exc)))
    live = args.mode == "live"
    jar = args.tla_jar or (Path(os.getenv("TLA_JAR", "tla2tools.jar")) if live else None)
    jar = jar and jar.resolve()
    def record(name, result):
        errors.extend(result.violations)
        report[name] = asdict(result)
    checks = [dict(tool="verus", actual_argv=c.VERUS, locked_argv=catalog["locked_ci_argv"].get("verus"))]
    record("surface_a", a.run_surface_a(catalog, repo_root, argv_checks=checks))
    bound = b.bind_all(catalog, repo_root, require_native=live)
    p95, total = bound.metrics["p95_ms"], bound.metrics["total_ms"]
    if not (p95 < 10.0 and total < 150.0):
        bound.violations.append(SurfaceViolation("E_AV_STALE_BINDING", "B", "latency", f"p95 {p95:.3f}, total {total:.3f} ms"))
        bound.metrics["p95_ms"] = p95 if math.isfinite(p95) else None  # JSON has no Infinity.
    bound.ok = not bound.violations
    record("surface_b", bound)
    record("surface_c", c.run_static_mutation_checks(catalog, repo_root))
    if not args.skip_role_check:
        try:
            commits = collect_git_commits(args.base, "HEAD", ROOT, spec_freeze_sha=args.spec_freeze_sha)
            issues = check_commit_role_separation(commits, spec_freeze_sha=args.spec_freeze_sha, require_signed=args.require_signed)
            report["role_check"] = dict(ok=not issues, commits=len(commits))
            errors.extend(issues)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            errors.append(SurfaceViolation("E_AV_ROLE", "role", args.base, str(exc)))
    else: report["role_check"] = dict(skipped=True)
    if live and not errors:
        try: errors.extend(_preflight(jar, repo_root))
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            errors.append(SurfaceViolation("E_AV_TOOLCHAIN_DRIFT", "live", "preflight", str(exc)))
    if not live or not errors:
        try: report["traces"] = _traces(jar, repo_root)
        except (OSError, ValueError, LookupError, TypeError, subprocess.SubprocessError) as exc:
            errors.append(SurfaceViolation("E_AV_TRACE_REJECT", "trace", "Specular", str(exc)))
    if live and not errors:
        with tempfile.TemporaryDirectory() as tmp:
            errors.extend(_live(catalog, jar, Path(tmp), report.setdefault("live", {}), repo_root,
                                run_mutations=args.run_mutations, write_mutations=args.write_mutations))
    report.update(ok=not errors, violations=[asdict(v) for v in errors])
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("static", "live"), default="static")
    for flag in ("--skip-role-check", "--require-signed", "--run-mutations", "--json"):
        parser.add_argument(flag, action="store_true")
    parser.add_argument("--spec-freeze-sha")
    parser.add_argument("--base", default="origin/master")
    parser.add_argument("--tla-jar", type=Path)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--write-mutations", type=Path)
    args = parser.parse_args(argv)
    report = dict(mode=args.mode, ok=False)
    try: _report(args, report)
    except Exception as exc:  # Every failure is a red report, never a traceback in its place.
        code = "E_AV_ARGV" if isinstance(exc, _ArgumentDrift) else "E_AV_COUNT_MISMATCH"
        report["violations"] = [asdict(SurfaceViolation(code, "runner", "", str(exc)))]
    print(json.dumps(report, sort_keys=True, indent=None if args.json else 2))
    return 0 if report["ok"] else 1
if __name__ == "__main__":
    raise SystemExit(main())
