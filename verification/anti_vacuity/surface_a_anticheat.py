"""Mechanical source checks and fail-closed verifier evidence checks."""

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path

@dataclass(frozen=True)
class SurfaceViolation:
    code: str
    gate: str
    path: str
    detail: str

@dataclass
class SurfaceAResult:
    ok: bool
    violations: list[SurfaceViolation]
    metrics: dict

ROOT = Path(__file__).resolve().parents[2]
LITERAL = r"""(?:b|c)?r(?P<marks>\#*)".*?"(?P=marks)|(?:b|c)?"(?:\\.|[^"\\])*"|b?'(?:\\.|[^'\\\n])'"""
_OPAQUE = re.compile(r"//[^\n]*|/\*|" + LITERAL, re.S)
_BLOCK = re.compile(r"/\*|\*/")
_FN = re.compile(r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:(proof|exec|spec)\s+)?fn\s+(\w+)")
_TRUST = r"\b(?:external(?:_body|_\w*_specification|_derive)?|assume_specification)\b"
_BAD_ATTR = re.compile(_TRUST + r"|\b(?:truncate|ignore|cfg_attr|should_panic|kani::stub\w*)\b")
_CFG = {"cfg(kani)", "cfg(test)", "cfg(any(kani,test))"}
_INCOMPLETE = re.compile(
    r"\b(?:TIMEOUT|UNKNOWN|SKIPPED|UNDETERMINED)\b"
    r"|(?i:\b(?:Status|Result|VERIFICATION:-)\s*[:=-]?\s*(?:timeout|unknown|skipped|undetermined)\b)"
    r"|(?i:\b(?:timed\s+out|rlimit\s+exceeded)\b)"
)

def _path(path):
    return (path.relative_to(ROOT) if path.is_relative_to(ROOT) else path).as_posix()

def _mask(text, keep_abi=False):
    parts, pos = [], 0
    while m := _OPAQUE.search(text, pos):
        end = m.end()
        if m[0] == "/*":
            depth = 1
            while depth:
                edge = _BLOCK.search(text, end)
                if not edge:
                    raise ValueError("unclosed comment")
                depth += 1 if edge[0] == "/*" else -1
                end = edge.end()
        parts.append(text[pos:m.start()])
        parts.append(m[0] if keep_abi and m[0] == '"C"' else " " * (end - m.start()))
        pos = end
    return "".join(parts) + text[pos:]

strip_rust_comments_and_strings = _mask

def _end(code, start):
    left = code[start]
    right = {"{": "}", "[": "]", "(": ")"}[left]
    depth = 0
    for i in range(start, len(code)):
        depth += (code[i] == left) - (code[i] == right)
        if not depth:
            return i + 1
    raise ValueError(f"unclosed {left}")

def _extract_attributes(source):
    """Yield offsets and compact token text, ignoring strings and nested comments."""
    code = _mask(source)
    for m in re.finditer(r"#\s*(!?)\s*\[", code):
        end = _end(code, m.end() - 1)
        yield m.start(), end, bool(m[1]), "".join(code[m.end():end - 1].split())

def _functions(code):
    attrs = {end: (start, attr) for start, end, inner, attr in _extract_attributes(code) if not inner}
    blocks = [(m.end(), _end(code, m.end() - 1)) for m in re.finditer(r"\bverus\s*!\s*\{", code)]
    for m in _FN.finditer(code):
        prefix, pos = [], m.start()
        while item := attrs.get(len(code[:pos].rstrip())):
            pos, attr = item
            prefix.append(attr)
        kind = m[1] or ("kani" if "kani::proof" in prefix else None)
        if not kind and any(lo <= m.start() < hi for lo, hi in blocks):
            kind = "exec"
        if kind in ("proof", "exec", "kani"):
            start = code.index("{", m.end())
            # Match expressions in postconditions have their own brace pairs.
            while re.search(r"\bmatch\s+[^{}]+$", code[m.end():start]):
                start = code.index("{", _end(code, start))
            yield kind, m[2], prefix, code[m.end():start], code[start:_end(code, start)]

def _predicates(code):
    for m in re.finditer(r"\bkani\s*::\s*(any_where|assume)\s*(?:::\s*<[^>]+>\s*)?\(", code):
        expr = code[m.end():_end(code, m.end() - 1) - 1]
        params = ""
        if m[1] == "any_where" and (closure := re.match(r"\s*(?:move\s*)?\|([^|]*)\|\s*(?:->\s*bool\s*)?", expr)):
            params, expr = closure[1], expr[closure.end():]
        yield expr, params

def forbidden_in_source(path, text, allowlist=None):
    code = _mask(text)
    attrs = list(_extract_attributes(code))
    bad = [attr for _, _, inner, attr in attrs if _BAD_ATTR.search(attr)
           or (attr.startswith("cfg(") and (inner or attr not in _CFG))]
    macros = [(m.start(), _end(code, m.end() - 1)) for m in re.finditer(r"\bmacro_rules\s*!\s*(?:r#)?\w+\s*[{(\[]", code)]
    for m in re.finditer(r"\b(?:assume_specification|assume_|assume|admit)\b", code):
        if (m[0] == "assume" and re.search(r"\bkani\s*::\s*$", code[:m.start()])
                and code[m.end():].lstrip().startswith("(") and not any(lo <= m.start() < hi for lo, hi in macros)):
            continue
        if m[0] != "assume_specification" or not any(lo <= m.start() < hi for lo, hi, _, _ in attrs):
            bad.append(m[0])
    bad.extend(expr for expr, params in _predicates(code) if _contradiction(expr, params))
    return [SurfaceViolation("E_AV_FORBIDDEN_TOKEN", "A1", path, token)
            for token in bad if token not in (allowlist or ())]

def check_a1_forbidden_tokens(files, allowlist=None):
    return [v for p in files for v in forbidden_in_source(_path(p), p.read_text("utf-8"), allowlist)]

def check_a2_tcb_manifest(files, tcb_allowlist):
    allowed = {(e["rel_path"], e["item_name"], e["body_hash"]) for e in tcb_allowlist}
    found = set()
    for path in files:
        source = path.read_text("utf-8")
        code = _mask(source, keep_abi=True)
        starts = [end for _, end, _, attr in _extract_attributes(code) if re.search(_TRUST, attr)]
        for pos in starts + [m.end() for m in re.finditer(r'\bassume_specification\b|\bextern\s*"C"', code)]:
            name = re.search(r"\b(?:fn|struct|enum|type|static|mod|trait)\s+(\w+)", code[pos:])
            item = re.search(r"[{;]", code[pos:])
            start = pos + item.start() if item else pos
            end = _end(code, start) if code[start:start + 1] == "{" else start + 1
            digest = hashlib.sha256(source[start:end].encode()).hexdigest()
            found.add((_path(path), name[1] if name else "extern", digest))
    return [SurfaceViolation("E_AV_TCB_DRIFT", "A2", path, f"{name} {digest}")
            for path, name, digest in sorted(found ^ allowed)]

def check_a3_budgets(files, budgets):
    errors = []
    for p in files:
        code = _mask(p.read_text("utf-8"))
        bad = re.findall(r"\b(?:exec_allows_no_decreases_clause|rlimit\s*\(\s*infinity\s*\))", code)
        for kind, name, attrs, _, _ in _functions(code):
            tool, key = ("kani", "unwind") if kind == "kani" else ("verus", "rlimit")
            limit = budgets.get(tool, {}).get(name)
            pattern = r"kani::unwind\((\d+)\)" if tool == "kani" else r"verifier(?:::rlimit\(\d+\)|\(rlimit\(\d+\)\))"
            values = [int(re.search(r"\d+", s)[0]) for s in attrs if re.fullmatch(pattern, s)]
            if type(limit) is not int or len(values) != 1 or not 0 < values[0] <= limit:
                bad.append(f"{name} {key} {values}, ceiling {limit}")
        errors.extend(SurfaceViolation("E_AV_BUDGET_INFLATED", "A3", _path(p), s) for s in bad)
    return errors

def check_rlimit_drift(verus_output: str, baseline_rlimit: int, max_drift: float = 0.10) -> list[SurfaceViolation]:
    found = re.findall(r"total smt-run:\s*\d+\s*ms,\s*(\d+)\s*rlimit\b", verus_output)
    if len(found) != 1 or int(found[0]) > baseline_rlimit * (1.0 + max_drift):
        return [SurfaceViolation("E_AV_BUDGET_INFLATED", "A3", "verus", f"unexpected total smt-run {found}")]
    return []

def check_a4_kani_reachability(kani_files, kani_output=None):
    errors = []
    for p in kani_files:
        for kind, name, _, _, body in _functions(_mask(p.read_text("utf-8"))):
            if kind != "kani":
                continue
            binding, unsigned = r"\blet\s+(?:mut\s+)?(\w+)\s*", r"\s*(u(?:8|16|32|64|128|size))\b"
            decls = re.findall(binding + ":" + unsigned, body)
            decls += re.findall(binding + r"=\s*kani\s*::\s*any\s*::\s*<" + unsigned + r"\s*>\s*\(\s*\)\s*;", body)
            predicates = list(_predicates(body))
            params = [f"{var}:{ty}" for var, ty in decls] + [p for _, p in predicates]
            if not re.search(r"\bkani\s*::\s*cover\s*!\s*\(", body) or _contradiction(
                    ",".join(expr for expr, _ in predicates), ",".join(params)):
                errors.append(SurfaceViolation("E_AV_UNREACHABLE", "A4", _path(p), name))
    in_cover = True
    for line in (kani_output or "").splitlines():
        if m := re.match(r"^\s*Check\s+\d+\s*:\s*(.*)$", line):
            in_cover = bool(re.search(r"\.cover\.", m[1], re.I))
        counts = re.search(r"(\d+)\s+of\s+(\d+)\s+cover properties satisfied", line, re.I)
        if ((counts and (int(counts[1]) < int(counts[2]) or int(counts[2]) == 0)) or
                re.search(r"\bcover\b.*\b(?:UNREACHABLE|UNSATISFIABLE)\b", line, re.I) or
                (in_cover and re.search(r"\bStatus:\s*(?:UNREACHABLE|UNSATISFIABLE)\b", line, re.I))):
            errors.append(SurfaceViolation("E_AV_UNREACHABLE", "A4", "kani", line.strip()))
    return errors

def inject_ensures_false_source(source: str, fn_name: str) -> str:
    match = re.search(rf"\bproof\s+fn\s+{re.escape(fn_name)}\b[^{{]*?\bensures\b", _mask(source))
    if not match:
        raise ValueError(f"missing ensures for {fn_name}")
    return source[:match.end()] + " false," + source[match.end():]

def check_a5_ensures_false_probe(probe_results: list[dict] | None = None, *, verus_files: list[Path] | None = None):
    return [SurfaceViolation("E_AV_VACUOUS_POST", "A5", r["target_id"], "ensures false accepted")
            for r in probe_results or [] if not r.get("exit_code") or re.search(r"\b0\s+errors?\b", r["output"], re.I)]

def _terms(expr):
    expr = expr.strip().rstrip(",").strip()
    if expr.startswith(("(", "{")) and _end(expr, 0) == len(expr):
        yield from _terms(expr[1:-1])
        return
    depth, cuts = 0, []
    for m in re.finditer(r"&&&?|==>|\|\||[(),\[\]{}]", expr):
        if m[0] in "([{":
            depth += 1
        elif m[0] in ")]}":
            depth -= 1
        elif not depth:
            cuts.append(m)
    commas = [m for m in cuts if m[0] == ","]
    if commas or (cuts and all(m[0].startswith("&&") for m in cuts)):
        start = 0
        for m in commas or cuts:
            yield from _terms(expr[start:m.start()])
            start = m.end()
        yield from _terms(expr[start:])
    elif expr:
        yield re.sub(r"^!\((\w+)\)$", r"!\1", "".join(expr.split()))

def _contradiction(expr, params=""):
    terms = {term.removeprefix("*") for term in _terms(expr)}
    unsigned = re.findall(r"\b(\w+)\s*:\s*(?:&\s*)?(?:nat|u(?:8|16|32|64|128|size))\b", params)
    low, high = dict.fromkeys(unsigned, 0), {}
    neq: dict[str, set[int]] = {}
    for term in terms:
        if term in ("false", "!true") or "!" + term in terms or re.fullmatch(r"([\w.]+)!=\1", term):
            return True
        if m := re.fullmatch(r"(-?\d+|[\w.]+)([<>]=?|==|!=)(-?\d+)", term):
            x, op, n = m[1], m[2], int(m[3])
            if re.fullmatch(r"-?\d+", x):
                low[x] = high[x] = int(x)
            if op in (">", ">=", "=="):
                low[x] = max(n + (op == ">"), low.get(x, n))
            if op in ("<", "<=", "=="):
                high[x] = min(n - (op == "<"), high.get(x, n))
            if op == "!=":
                neq.setdefault(x, set()).add(n)
            if x in low and x in high and (low[x] > high[x] or low[x] == high[x] in neq.get(x, ())):
                return True
    return False

def check_a6_requires_witness(verus_files, witness_results=None):
    errors = []
    for p in verus_files:
        graph, required, bad = {}, set(), set()
        for kind, name, _, header, body in _functions(_mask(p.read_text("utf-8"))):
            if kind != "proof":
                continue
            graph[name] = set(re.findall(r"(?<![.\w:])(?:self\s*::\s*)?(\w+)\s*(?:::\s*<[^>]+>\s*)?\(", body))
            if m := re.search(r"\brequires\b(.*?)(?:\bensures\b|\bdecreases\b|$)", header, re.S):
                required.add(name)
                if _contradiction(m[1], header[:m.start()]):
                    bad.add(name)
        reached = {n for n in graph if n.startswith("witness_")}
        queue = deque(reached)
        while queue:
            new = (graph[queue.popleft()] & graph.keys()) - reached
            reached.update(new)
            queue.extend(new)
        for name in sorted(bad | (required - reached)):
            detail = name if reached or name in bad else "missing concrete witness"
            errors.append(SurfaceViolation("E_AV_VACUOUS_PRE", "A6", _path(p), detail))
    for r in witness_results or []:
        if (r.get("exit_code", 0) != 0 or not r.get("ok", True) or not r.get("success", True)
                or r.get("status") in ("failed", "error", "timeout", "unknown", "skipped")):
            errors.append(SurfaceViolation("E_AV_VACUOUS_PRE", "A6", r.get("target_id", ""), "witness failed"))
    return errors

def check_a7_toolchain_lock(lock_path: Path, observed: dict | None = None):
    try:
        lock = json.loads(lock_path.read_text("utf-8"))
        v, k, s, rust, t = (lock[key] for key in ("verus", "kani", "soteria_rust", "rust", "tla"))
        z = v["z3"]
        pins = dict(verus_version=v["version"], verus_git_rev=v["git_rev"], z3_version=z["version"],
                    kani_version=k["version"], cbmc_version=k["cbmc"], tla2tools_version=t["tla2tools_version"],
                    java_major=t["java"], rust_stable=rust["stable"], rust_beta=rust["beta"],
                    rust_nightly=rust["nightly"], verus_archive_sha256=v["archive_sha256"],
                    verus_binary_sha256=v["binary_sha256"], kani_archive_sha256=k["archive_sha256"],
                    z3_sha256=z["sha256"], tla2tools_sha256=t["tla2tools_sha256"])
        if lock["schema"] != "csl.toolchains/v1" or not isinstance(s, dict) or s.get("status") not in (
                "deferred_to_miri_tree_borrows", "live"):
            raise ValueError("schema or Soteria status")
        if s.get("status") == "deferred_to_miri_tree_borrows" and not (
                isinstance(s.get("waiver"), str) and s["waiver"].strip()):
            raise ValueError("missing Soteria waiver")
        versions = dict(rust_beta=r"beta-\d{4}-\d\d-\d\d", rust_nightly=r"nightly-\d{4}-\d\d-\d\d",
                        verus_version=r"(?:\d+\.){4}[0-9a-f]{7,40}", java_major=r"\d+", tla2tools_version=r"v\d+\.\d+\.\d+")
        for key, value in pins.items():
            pattern = (r"[0-9a-fA-F]{64}" if key.endswith("sha256") else r"[0-9a-fA-F]{40}"
                       if key.endswith("git_rev") else versions.get(key, r"\d+\.\d+\.\d+"))
            if not re.fullmatch(pattern, value, re.ASCII):
                raise ValueError(key)
        pins.update(verus_sha256=v["binary_sha256"], kani_sha256=k["archive_sha256"])
        for key, value in (observed or {}).items():
            if pins[key] != value:
                raise ValueError(f"observed {key} differs from lock")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        return [SurfaceViolation("E_AV_TOOLCHAIN_DRIFT", "A7", _path(lock_path), str(exc))]
    return []

def _kani_complete(output, names):
    summary = re.findall(r"Complete\s*-\s*(\d+) successfully verified harness(?:es)?, (\d+) failures?, (\d+) total", output)
    if summary and summary != [(str(len(names)), "0", str(len(names)))]:
        return False
    chunks = re.split(r"(?im)^\s*(?:checking\s+harness|harness)\s*:?\s+", output)[1:]
    if not chunks:
        return bool(summary)
    return all(any(re.search(rf"\b{re.escape(n)}\b", c.split("\n")[0]) and "VERIFICATION:- SUCCESSFUL" in c
                   for c in chunks) for n in names)

def strip_tla_comments(text):
    return re.sub(r"\\\*[^\n]*|\(\*.*?\*\)", " ", text, flags=re.S)

def check_a8_verifier_output_and_argv(inventory, *, verus_output=None, kani_output=None, tlc_output=None,
                                      argv_checks=None, verus_files=None, kani_files=None, tla_files=None):
    errors = []
    def mismatch(tool, reason):
        errors.append(SurfaceViolation("E_AV_COUNT_MISMATCH", "A8", tool, reason))

    for tool, files, key in (("verus", verus_files, "verus_proofs"), ("kani", kani_files, "kani_harnesses")):
        if files is not None:
            found = [n for p in files for k, n, *_ in _functions(_mask(p.read_text("utf-8"))) if (k == "kani") == (tool == "kani")]
            if sorted(found) != sorted(inventory[key]):
                mismatch(tool, f"inventory differs {set(found) ^ set(inventory[key])}")
    if tla_files is not None:
        model, cfg = (strip_tla_comments(p.read_text("utf-8")) for p in tla_files)
        for prop in inventory["tla_properties"]:
            if prop not in cfg.split() or not re.search(rf"^{re.escape(prop)}\s*==", model, re.M):
                mismatch("tlc", f"missing {prop}")
    for tool, output in (("verus", verus_output), ("kani", kani_output), ("tlc", tlc_output)):
        if output is None:
            continue
        if _INCOMPLETE.search(output):
            mismatch(tool, "incomplete verification")
        elif tool == "verus":
            results = re.findall(r"verification results::\s*(\d+) verified, (\d+) errors?\b", output)
            if results != [(str(inventory["expected_verus_verified_count"]), "0")]:
                mismatch(tool, "unexpected verification summary")
        elif tool == "kani" and (re.search(r"VERIFICATION:-\s*FAILED", output) or
                                 not _kani_complete(output, inventory["kani_harnesses"])):
            mismatch(tool, "missing successful harnesses")
        elif tool == "tlc" and "Model checking completed. No error has been found." not in output:
            mismatch(tool, "incomplete model check")
    for check in argv_checks or []:
        actual = check["actual_argv"]
        if not actual or actual != check["locked_argv"] or (check["tool"] == "verus" and "--no-cheating" not in actual) or any(
                arg.split("=")[0] in ("--exclude", "--no-verify", "--skip") for arg in actual):
            errors.append(SurfaceViolation("E_AV_ARGV", "A8", check["tool"], "unlocked verifier invocation"))
    return errors

def run_surface_a(catalog, repo_root, *, observed=None, probe_results=None, witness_results=None, **evidence):
    base = repo_root / "verification"
    verus, kani = (sorted((base / tool / "src").rglob("*.rs")) for tool in ("verus", "kani"))
    files, inv = verus + kani, catalog["inventory"]
    errors = check_a1_forbidden_tokens(files) + check_a2_tcb_manifest(files, catalog["tcb_allowlist"])
    errors += check_a3_budgets(files, catalog["budgets"])
    errors += check_a4_kani_reachability(kani, evidence.get("kani_output"))
    errors += check_a5_ensures_false_probe(probe_results) + check_a6_requires_witness(verus, witness_results)
    errors += check_a7_toolchain_lock(base / "toolchains.lock.json", observed)
    tla = [base / ("tla/LeaseCommitPoint." + ext) for ext in ("tla", "cfg")]
    errors += check_a8_verifier_output_and_argv(inv, verus_files=verus, kani_files=kani, tla_files=tla, **evidence)
    for key, tool in (("verus_proofs", "verus"), ("kani_harnesses", "kani")):
        if sorted(inv[key]) != sorted(catalog["budgets"][tool]):
            errors.append(SurfaceViolation("E_AV_COUNT_MISMATCH", "A8", tool, "inventory differs from budgets"))
    metrics = dict(verus_files=len(verus), kani_files=len(kani), probes=len(probe_results or []),
                   verus_proofs=len(inv["verus_proofs"]), kani_harnesses=len(inv["kani_harnesses"]))
    return SurfaceAResult(not errors, errors, metrics)
