"""Mechanical source checks and fail-closed verifier evidence checks."""
import hashlib, json, re
from bisect import bisect_left
from collections import deque
from dataclasses import dataclass
from pathlib import Path
@dataclass(frozen=True)
class SurfaceViolation:
    code: str; gate: str; path: str; detail: str
@dataclass
class SurfaceAResult:
    ok: bool; violations: list[SurfaceViolation]; metrics: dict
ROOT = Path(__file__).resolve().parents[2]
LITERAL = r"""(?:b|c)?r(?P<marks>\#*)".*?"(?P=marks)|(?:b|c)?"(?:\\.|[^"\\])*"|b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'"""
_OPAQUE = re.compile(r"//[^\n]*|/\*|" + LITERAL, re.S)
_BLOCK = re.compile(r"/\*|\*/")
_FN = re.compile(r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:(proof|exec|spec)\s+)?fn\s+(?:r#)?(\w+)")
_STOP_MACRO = r"\b(?:panic|unreachable|todo|unimplemented)\s*!"
_TRUST = r"\b(?:external(?:_body|_\w*_specification|_derive)?|assume_specification)\b"
_BAD_ATTR = re.compile(_TRUST + r"|\b(?:assume_termination|truncate|ignore|cfg_attr|should_panic|kani::stub\w*)\b")
_CMP = re.compile(r"(?<![=<>!-])([<>]=?|==|!=)(?![=<>])")
_NEG_OP = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}
_INT_SUF = r"(?:[ui](?:8|16|32|64|128|size)|nat|int)"
_CFG = {"cfg(kani)", "cfg(test)", "cfg(any(kani,test))"}
_INCOMPLETE = re.compile(r"\b(?:TIMEOUT|UNKNOWN|SKIPPED|UNDETERMINED)\b|(?i:\b(?:Status|Result|VERIFICATION:-)\s*[:=-]?\s*(?:timeout|unknown|skipped|undetermined)\b|\b(?:timed\s+out|rlimit\s+exceeded)\b)")
def _path(path): return (path.relative_to(ROOT) if path.is_relative_to(ROOT) else path).as_posix()
def _mask(text, keep_strings=False):
    parts, pos = [], 0
    while m := _OPAQUE.search(text, pos):
        end = m.end()
        if m[0] == "/*":
            depth = 1
            while depth:
                if not (edge := _BLOCK.search(text, end)): raise ValueError("unclosed comment")
                depth += 1 if edge[0] == "/*" else -1; end = edge.end()
        parts.append(text[pos:m.start()])
        parts.append(m[0] if keep_strings and not m[0].startswith(("//", "/*")) else " " * (end - m.start()))
        pos = end
    return "".join(parts) + text[pos:]
strip_rust_comments_and_strings = _mask
def _end(code, start):
    left, depth, right = code[start], 0, {"{": "}", "[": "]", "(": ")"}[code[start]]
    for i in range(start, len(code)):
        depth += (code[i] == left) - (code[i] == right)
        if not depth: return i + 1
    raise ValueError(f"unclosed {left}")
def _item_end(code, i):
    while i < len(code):
        if code[i] in "{;": return _end(code, i) if code[i] == "{" else i + 1
        i = _end(code, i) if code[i] in "([" else i + 1
    return i
def _skip_angles(s, i):
    d = 0
    while i < len(s):
        if s[i:i + 2] == "->": i += 2; continue
        d += (s[i] == "<") - (s[i] == ">"); i += 1
        if not d: break
    return i
def _no_turbofish(s):
    out, i = [], 0
    while (at := s.find("::<", i)) != -1: out.append(s[i:at]); i = _skip_angles(s, at + 2)
    return "".join(out) + s[i:]
def _fn_params(header):
    s = header.lstrip()
    if s.startswith("<"): s = s[_skip_angles(s, 0):]
    return s[s.index("(") + 1:_end(s, s.index("(")) - 1] if "(" in s else ""
def _extract_attributes(source):
    """Yield offsets and compact token text, ignoring strings and nested comments."""
    code = _mask(source)
    for m in re.finditer(r"#\s*(!?)\s*\[", code):
        end = _end(code, m.end() - 1)
        yield m.start(), end, bool(m[1]), "".join(code[m.end():end - 1].split())
def _functions(code):
    attrs = {end: (start, attr) for start, end, inner, attr in _extract_attributes(code) if not inner}
    blocks = [(m.end(), _end(code, m.end() - 1)) for m in re.finditer(r"\bverus\s*!\s*\{", code)]
    outer_end = 0
    for m in _FN.finditer(code):
        if m.start() < outer_end: continue
        prefix, pos = [], m.start()
        while item := attrs.get(len(code[:pos].rstrip())): pos, attr = item; prefix.append(attr)
        kind = m[1] or ("kani" if "kani::proof" in prefix else None)
        if not kind and any(lo <= m.start() < hi for lo, hi in blocks): kind = "exec"
        if kind in ("proof", "exec", "kani"):
            start = code.index("{", m.end())
            while re.search(r"\bmatch\s+[^{}]+$", code[m.end():start]): start = code.index("{", _end(code, start))
            outer_end = _end(code, start)
            yield kind, m[2], prefix, code[m.end():start], code[start:outer_end]
        elif (tail := re.search(r"[{;]", code[m.end():])) and tail[0] == "{":
            outer_end = _end(code, m.end() + tail.start())
def _predicates(code, top_only=False):
    chunks, pending = ([], [code]) if top_only else ([code], [])
    while pending:
        seg = pending.pop(); s = stmt = i = int(seg.startswith("{")); n = len(seg) - s
        while i < n:
            if seg[i] == "{":
                end = _end(seg, i); chunks.append(seg[s:i])
                if (m := re.fullmatch(r"(?:(?:let\b[^=]+|[\w.]+)\s*=\s*)?(?:'(\w+)\s*:\s*)?(?:unsafe\s*)?", seg[stmt:i].strip())) and not re.search(r"\blet\b" + (rf"|\bbreak\s*'{m[1]}\b" if m[1] else ""), seg[i:end]): pending.append(seg[i:end])
                s = stmt = i = end
            else: stmt = i + 1 if seg[i] == ";" else stmt; i = _end(seg, i) if seg[i] in "([" else i + 1
        chunks.append(seg[s:n])
    for chunk in chunks:
        for m in re.finditer(r"\bkani\s*::\s*(any_where|assume)\s*(?:::\s*<[^>]+>\s*)?\(", chunk):
            expr, params = chunk[m.end():_end(chunk, m.end() - 1) - 1], ""
            if m[1] == "any_where" and (cl := re.match(r"\s*(?:move\s*)?\|([^|]*)\|\s*(?:->\s*bool\s*)?", expr)):
                params, expr = cl[1], expr[cl.end():]
            yield m[1], expr, params
def _safe_path_attr(raw, inner):
    m = re.fullmatch(r'#\s*\[\s*path\s*=\s*"([A-Za-z0-9_][A-Za-z0-9_.-]*\.rs)"\s*\]', _mask(raw, True))
    return (not inner) and bool(m) and ".." not in m[1]
def forbidden_in_source(path, text, allowlist=None):
    code = _mask(text)
    attrs = list(_extract_attributes(code))
    is_verus = bool(re.search(r"(?:^|[/\\])verus[/\\]", path) or re.search(r"\b(?:verus\s*!|(?:proof|spec|exec)\s+fn)\b", code))
    cfg_ok = {"cfg(test)"} if is_verus else _CFG
    bad = [attr for s, e, inner, attr in attrs if _BAD_ATTR.search(attr) or "$" in attr
           or (attr.startswith("cfg(") and (inner or attr not in cfg_ok))
           or (re.search(r"(?:^|::)(?:r#)?path(?:=|\(|$)", attr) and not _safe_path_attr(text[s:e], inner))]
    bad.extend("".join(m[0].split()) for m in re.finditer(
        r"\b(?:r#)?include(?:_str|_bytes)?\s*!(?!=)|\$\w+\s*!(?!=)|\buse\b[^;]*\b(?:r#)?include(?:_str|_bytes)?\b", code))
    macros = [(m.start(), _end(code, m.end() - 1)) for m in re.finditer(r"\bmacro_rules\s*!\s*(?:r#)?\w+\s*[{(\[]", code)]
    if is_verus: bad.extend("macro_rules!" for lo, hi in macros if not re.search(r"\b(?:assume_specification|assume_|assume|admit)\b", code[lo:hi]))
    for m in re.finditer(r"\b(?:assume_specification|assume_|assume|admit)\b", code):
        if (m[0] == "assume" and re.search(r"\bkani\s*::\s*$", code[:m.start()])
                and code[m.end():].lstrip().startswith("(") and not any(lo <= m.start() < hi for lo, hi in macros)):
            continue
        if m[0] != "assume_specification" or not any(lo <= m.start() < hi for lo, hi, _, _ in attrs):
            bad.append(m[0])
    bad.extend(expr for _, expr, params in _predicates(code) if _contradiction(expr, params))
    return [SurfaceViolation("E_AV_FORBIDDEN_TOKEN", "A1", path, tok) for tok in bad if tok not in (allowlist or ())]
def check_a1_forbidden_tokens(files, allowlist=None): return [v for p in files for v in forbidden_in_source(_path(p), p.read_text("utf-8"), allowlist)]
def check_a2_tcb_manifest(files, tcb_allowlist):
    allowed, found = {(e["rel_path"], e["item_name"], e["body_hash"]) for e in tcb_allowlist}, set()
    for path in files:
        source = path.read_text("utf-8")
        code = _mask(source)
        starts = [end for _, end, _, attr in _extract_attributes(code) if re.search(_TRUST, attr)]
        for pos in starts + [m.end() for m in re.finditer(r"\bassume_specification\b|\bextern\b(?!\s+crate\b)", code)]:
            item = re.search(r"[{;]", code[pos:])
            start = pos + item.start() if item else pos
            end = _end(code, start) if code[start:start + 1] == "{" else start + 1
            name = re.search(r"\b(?:fn|struct|enum|type|static|mod|trait)\s+(\w+)", code[pos:end])
            digest = hashlib.sha256(source[start:end].encode()).hexdigest()
            found.add((_path(path), name[1] if name else "extern", digest))
    return [SurfaceViolation("E_AV_TCB_DRIFT", "A2", path, f"{name} {digest}") for path, name, digest in sorted(found ^ allowed)]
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
            if type(limit) is not int or len(values) != 1 or not 0 < values[0] <= limit: bad.append(f"{name} {key} {values}, ceiling {limit}")
        errors.extend(SurfaceViolation("E_AV_BUDGET_INFLATED", "A3", _path(p), s) for s in bad)
    return errors
def check_rlimit_drift(verus_output: str, baseline_rlimit: int, max_drift: float = 0.10) -> list[SurfaceViolation]:
    found = re.findall(r"total smt-run:\s*\d+\s*ms,\s*(\d+)\s*rlimit\b", verus_output)
    if len(found) != 1 or int(found[0]) > baseline_rlimit * (1.0 + max_drift): return [SurfaceViolation("E_AV_BUDGET_INFLATED", "A3", "verus", f"unexpected total smt-run {found}")]
    return []
def check_a4_kani_reachability(kani_files, kani_output=None):
    errors = []
    for p in kani_files:
        for kind, name, _, _, body in _functions(_mask(p.read_text("utf-8"))):
            if kind != "kani": continue
            binding, unsigned = r"\blet\s+(?:mut\s+)?(\w+)\s*", r"\s*(u(?:8|16|32|64|128|size))\b"
            decls = re.findall(binding + ":" + unsigned, body) + re.findall(binding + r"=\s*kani\s*::\s*any\s*::\s*<" + unsigned + r"\s*>\s*\(\s*\)\s*;", body)
            decl_params = ",".join(f"{var}:{ty}" for var, ty in decls)
            top_assumes = [e for k, e, _ in _predicates(body, top_only=True) if k == "assume"]
            unsat = (bool(top_assumes) and _contradiction(",".join(top_assumes), decl_params)) or any(
                _contradiction(e, f"{decl_params},{cp}") for k, e, cp in _predicates(body) if k == "any_where")
            if not re.search(r"\bkani\s*::\s*cover\s*!\s*\(", body) or unsat:
                errors.append(SurfaceViolation("E_AV_UNREACHABLE", "A4", _path(p), name))
    in_cover = True
    for line in (kani_output or "").splitlines():
        if m := re.match(r"^\s*Check\s+\d+\s*:\s*(.*)$", line): in_cover = bool(re.search(r"\.cover\.", m[1], re.I))
        counts = re.search(r"(\d+)\s+of\s+(\d+)\s+cover properties satisfied", line, re.I)
        if ((counts and (int(counts[1]) < int(counts[2]) or int(counts[2]) == 0)) or
                re.search(r"\bcover\b.*\b(?:UNREACHABLE|UNSATISFIABLE)\b", line, re.I) or
                (in_cover and re.search(r"\bStatus:\s*(?:UNREACHABLE|UNSATISFIABLE)\b", line, re.I))):
            errors.append(SurfaceViolation("E_AV_UNREACHABLE", "A4", "kani", line.strip()))
    return errors
def inject_ensures_false_source(source: str, fn_name: str) -> str:
    match = re.search(rf"\bproof\s+fn\s+{re.escape(fn_name)}\b[^{{]*?\bensures\b", _mask(source))
    if not match: raise ValueError(f"missing ensures for {fn_name}")
    return source[:match.end()] + " false," + source[match.end():]
def check_a5_ensures_false_probe(probe_results: list[dict] | None = None, *, verus_files: list[Path] | None = None):
    return [SurfaceViolation("E_AV_VACUOUS_POST", "A5", r["target_id"], "ensures false accepted") for r in probe_results or [] if not r.get("exit_code") or re.search(r"\b0\s+errors?\b", r["output"], re.I)]
def _terms(expr):
    expr = expr.strip().rstrip(",").strip()
    if expr.startswith(("(", "{")) and _end(expr, 0) == len(expr): yield from _terms(expr[1:-1]); return
    depth, in_pipe, cuts = 0, False, []
    for m in re.finditer(r"&&&?|<==>?|==>|\|\||[|(),\[\]{}]", expr):
        tok = m[0]
        if tok in "([{": depth += 1
        elif tok in ")]}": depth -= 1
        elif tok == "|" and not depth: in_pipe = not in_pipe
        elif not depth and not in_pipe: cuts.append(m)
    commas = [m for m in cuts if m[0] == ","]
    split_and = cuts and not re.match(r"^(?:exists|forall|if)\b", expr) and all(m[0].startswith("&&") for m in cuts)
    if commas or split_and:
        start = 0
        for m in commas or cuts: yield from _terms(expr[start:m.start()]); start = m.end()
        yield from _terms(expr[start:])
    elif expr:
        yield re.sub(r"^!\((\w+)\)$", r"!\1", "".join(re.sub(r"\bas\s+int\b", "", expr).split()))
def _atom(s):
    if s.count("(") != s.count(")"): return None
    while s.startswith("(") and s.endswith(")") and _end(s, 0) == len(s): s = s[1:-1]
    s = s.removeprefix("*")
    if s in ("true", "false"): return "\0b", int(s == "true")
    if m := re.fullmatch(rf"(-?\d[\d_]*){_INT_SUF}?", s): return "", int(m[1].replace("_", ""))
    if m := re.fullmatch(rf"([A-Za-z_][\w.:]*)(?:([+-])(\d[\d_]*){_INT_SUF}?)?", s):
        return m[1], int(m[2] + m[3].replace("_", "")) if m[2] else 0
    if m := re.fullmatch(rf"(-?\d[\d_]*){_INT_SUF}?\+([A-Za-z_][\w.:]*)", s): return m[2], int(m[1].replace("_", ""))
    return None
def _contradiction(expr, params=""):
    terms = {term.removeprefix("*") for term in _terms(expr)}
    dist: dict[str, dict[str, int]] = {"": {"": 0}}
    neq = []
    def add(u, v, c):
        for n in (u, v): dist.setdefault(n, {n: 0})
        dist[v][u] = min(c, dist[v].get(u, c))
    for u in re.findall(r"\b(\w+)\s*:\s*(?:&\s*)?(?:nat|u(?:8|16|32|64|128|size))\b", params): add("", u, 0)
    for term in terms:
        if term in ("false", "!true") or "!" + term in terms or f"!({term})" in terms or re.fullmatch(r"([\w.]+)!=\1", term):
            return True
        if term.startswith("!(") and term.endswith(")") and _end(term, 1) == len(term):
            inner = _no_turbofish(term[2:-1])
            if not any(tok in inner for tok in ("&&", "||", "==>", "<==", "|")) and len(sp := _CMP.split(inner)) == 3:
                term = f"{sp[0]}{_NEG_OP[sp[1]]}{sp[2]}"
        if any(tok in term for tok in ("==>", "<==", "||", "|")): continue
        if m := re.fullmatch(r"(!)?([A-Za-z_][\w.:]*)", term):
            if m[2] not in ("true", "false"):
                val = 0 if m[1] else 1; add(m[2], "\0b", val); add("\0b", m[2], -val)
            continue
        parts = _CMP.split(_no_turbofish(term))
        for i in range(0, len(parts) - 2 if len(parts) % 2 else 0, 2):
            left, op, right = parts[i], parts[i + 1], parts[i + 2]
            lhs, rhs = _atom(left), _atom(right)
            if not lhs and rhs and rhs[0] == "" and (dm := re.fullmatch(r"([A-Za-z_][\w.:]*)-([A-Za-z_][\w.:]*)", left)):
                lhs, rhs = (dm[1], 0), (dm[2], rhs[1])
            elif lhs and lhs[0] == "" and not rhs and (dm := re.fullmatch(r"([A-Za-z_][\w.:]*)-([A-Za-z_][\w.:]*)", right)):
                lhs, rhs = (dm[2], lhs[1]), (dm[1], 0)
            if lhs and rhs:
                (a, ca), (b, cb) = lhs, rhs
                if op in ("<", "<=", "=="): add(a, b, cb - ca - (op == "<"))
                if op in (">", ">=", "=="): add(b, a, ca - cb - (op == ">"))
                if op == "!=":
                    for n in (a, b): dist.setdefault(n, {n: 0})
                    neq.append((a, b, cb - ca))
    for k in list(dist):
        for i in dist:
            if k in dist[i]:
                dik = dist[i][k]
                for j, dkj in list(dist[k].items()): dist[i][j] = min(dik + dkj, dist[i].get(j, dik + dkj))
        if dist[k][k] < 0: return True
    return any(dist[b].get(a, d + 1) <= d and dist[a].get(b, -d + 1) <= -d for a, b, d in neq)
_R_STOP, _R_LET, _R_CUT, _R_CALL, _R_ID, _R_IA = (re.compile(p) for p in (r"\b(?:return|break|continue)\b|" + _STOP_MACRO, r"^\s*(?:let|const|static)\b([^;=]*)", r"(?:^|[^\w&|])(?:move\s+)?\|[^|]*\||&&|\|\||\b(?:if|match|while|for|loop|fn)\b|(?:(?<!\br)#|\{)", r"(?<![.\w:])(?:self\s*::\s*)?(?:r#)?(\w+)\s*(?:::\s*<[^>]+>\s*)?\(", r"\b(?:r#)?([A-Za-z_]\w*)", r"\{\s*#\s*!\s*\["))
def _uncond_calls(body):
    calls, shadow, undo, stack, pairs, opens, empty = set(), set(), [[]], [(1, len(body) - 1, False)], {}, {"{": [], "[": [], "(": []}, frozenset()
    for k, c in enumerate(body):
        if c in opens: opens[c].append(k)
        elif c in "}])" and opens[opp := {"}": "{", "]": "[", ")": "("}[c]]: pairs[opens[opp].pop()] = k + 1
    stops = [m.start() for m in re.finditer(r"\b(?:return|loop)\b|\bwhile\s+\(*\s*true\b|" + _STOP_MACRO, body)]
    def scan(chunk, suppress=False):
        if not chunk.strip(): return 0, chunk, False, None
        j = 0
        while "#" in chunk and (am := re.match(r"\s*#\s*!?\s*\[", chunk[j:])): j = _end(chunk, j + am.end() - 1)
        chunk, had = chunk[j:], bool(j)
        stopped = bool(m := _R_STOP.search(chunk)); work, pend = chunk[:m.start()] if stopped else chunk, None
        if lm := _R_LET.match(work):
            if "{" in lm[1]: return 1, chunk, True, None
            pend, work = set(_R_ID.findall(re.sub(r":[^,)=]+", "", lm[1]) if ":" in lm[1] else lm[1])), work[lm.end():]
        if not had and not suppress and "(" in work:
            while "!" in work and (mm := re.search(r"\b(?:r#)?\w+\s*!\s*[(\[{]", work)):
                try: work = work[:mm.start()] + " " + work[_end(work, mm.end() - 1):]
                except ValueError: work = work[:mm.start()]
            if cut := _R_CUT.search(work): work = work[:cut.start()]
            calls.update(set(_R_CALL.findall(work)) - shadow)
        return 2 if stopped else 0, chunk, had, pend
    while stack:
        if (frame := stack.pop())[0] is None:
            shadow.difference_update(undo.pop()); shadow.update(added := frame[1] - shadow); undo[-1].extend(added); continue
        i, n, mid = frame; s = i; after_skip = cont = mid
        while i <= n:
            ch = body[i] if i < n else ""
            if not ch or ch in ";{":
                end, (st, head, had, pend) = ((pairs.get(i) or _end(body, i)) if ch == "{" else i + 1), scan(chunk := body[s:i], cont or (after_skip and not re.match(r"^\s*(?:(?!(?:as|else|in|is|where|implies|by)\b)[A-Za-z_]|#\s*!?\s*\[)", chunk)))
                if st == 2: return calls
                if st or (ch == "{" and head.strip() and re.match(r"^\s*(?:let|const|static)\b[^=]*$", head)): break
                if ch == "{":
                    iattr, bh, lbi = bool(_R_IA.match(body, i, end)), not head.strip(), bool(re.match(r"^\s*let\b[^;=]*=\s*$", head))
                    walk = not cont and not had and (((bh and not after_skip) or lbi) and not iattr or (re.match(r"^\s*assert\s*\(", head) and re.search(r"\bby\s*$", head) and not re.search(r"\b(?:forall|exists|implies|if|while|for|match|fn|loop|else)\b|==>|<==", head)))
                    div = bool((not bh and re.match(r"^\s*(?:loop\b|while\s+\(*\s*true\b)", head)) or bisect_left(stops, i) < bisect_left(stops, end))
                    if walk: stack.extend(([] if div else [(end, n, lbi)]) + [(None, pend if lbi else empty), (i + 1, end - 1, False)]); undo.append([]); break
                    if div: return calls
                    after_skip, cont = True, cont or not re.match(r"^\s*(?:(?:if|else|while|for|loop|match|assert|fn|proof|exec|spec|unsafe|async|pub|impl|trait|mod|struct|enum|union)\b|'\w+\s*:)", head)
                else: after_skip = cont = False
                if pend: shadow.update(added := pend - shadow); undo[-1].extend(added)
                s = i = end
            else: i = (pairs.get(i) or _end(body, i)) if ch in "([" else i + 1
    return calls
def check_a6_requires_witness(verus_files, witness_results=None):
    errors = []
    for p in verus_files:
        code = _mask(p.read_text("utf-8"))
        fns, has_mac = re.findall(r"\bfn\s+(?:r#)?(\w+)", code), bool(re.search(r"\bmacro_rules\s*!", code))
        poisoned = {n for n in fns if fns.count(n) > 1} | {n for u in re.findall(r"\buse\b[^;]*", code) for n in re.findall(r"\bas\s+(?:r#)?(\w+)", u)}
        mod_code = "\n".join(code[m.start():_end(code, m.end() - 1)] for m in re.finditer(r"\bmod\s+(?:r#)?\w+\s*\{", code))
        dead_code = "\n".join(code[s:_item_end(code, e)] for s, e, inner, attr in _extract_attributes(code)
                              if not inner and attr.startswith("cfg(") and attr not in ("cfg(test)", "cfg(any(kani,test))"))
        graph, required, bad, valid = {}, set(), set(), set()
        for kind, name, attrs, header, body in _functions(code):
            if kind not in ("proof", "exec"): continue
            req = re.search(r"\brequires\b(.*?)(?:\bensures\b|\bdecreases\b|\brecommends\b|\bno_unwind\b|\bopens_invariants\b|\breturns\b|$)", header, re.S)
            if req and _contradiction(req[1], _fn_params(header)): bad.add(name)
            if kind != "proof": continue
            has_use, fn_pat = bool(re.search(r"\b(?:use|const|static|struct|enum|union)\b", body)), rf"\bproof\s+fn\s+(?:r#)?{re.escape(name)}\b"
            in_mod = bool(mod_code and re.search(fn_pat, mod_code))
            if name in poisoned or has_use or in_mod: bad.add(name)
            if dead_code and re.search(fn_pat, dead_code):
                if name.startswith("witness_"): bad.add(name)
                continue
            graph[name] = set() if (has_use or in_mod) else _uncond_calls(body)
            if name.startswith("witness_"):
                if req or _fn_params(header).strip() or in_mod or has_use or has_mac: bad.add(name)
                elif body[1:-1].strip(): valid.add(name)
            elif req: required.add(name)
        reached, queue = set(valid), deque(valid)
        while queue:
            new = (graph[queue.popleft()] & graph.keys()) - reached
            reached.update(new); queue.extend(new)
        for name in sorted(bad | (required - reached)): errors.append(SurfaceViolation("E_AV_VACUOUS_PRE", "A6", _path(p), name if reached or name in bad else "missing concrete witness"))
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
        pins = dict(verus_version=v["version"], verus_git_rev=v["git_rev"], z3_version=z["version"], kani_version=k["version"],
                    cbmc_version=k["cbmc"], tla2tools_version=t["tla2tools_version"], java_major=t["java"], rust_stable=rust["stable"],
                    rust_beta=rust["beta"], rust_nightly=rust["nightly"], verus_archive_sha256=v["archive_sha256"],
                    verus_binary_sha256=v["binary_sha256"], kani_archive_sha256=k["archive_sha256"], z3_sha256=z["sha256"], tla2tools_sha256=t["tla2tools_sha256"])
        if lock["schema"] != "csl.toolchains/v1" or not isinstance(s, dict) or s.get("status") not in ("deferred_to_miri_tree_borrows", "live"):
            raise ValueError("schema or Soteria status")
        if s.get("status") == "deferred_to_miri_tree_borrows" and not (isinstance(s.get("waiver"), str) and s["waiver"].strip()):
            raise ValueError("missing Soteria waiver")
        versions = dict(rust_beta=r"beta-\d{4}-\d\d-\d\d", rust_nightly=r"nightly-\d{4}-\d\d-\d\d",
                        verus_version=r"(?:\d+\.){4}[0-9a-f]{7,40}", java_major=r"\d+", tla2tools_version=r"v\d+\.\d+\.\d+")
        for key, value in pins.items():
            pattern = r"[0-9a-fA-F]{64}" if key.endswith("sha256") else r"[0-9a-fA-F]{40}" if key.endswith("git_rev") else versions.get(key, r"\d+\.\d+\.\d+")
            if not re.fullmatch(pattern, value, re.ASCII): raise ValueError(key)
        pins.update(verus_sha256=v["binary_sha256"], kani_sha256=k["archive_sha256"])
        for key, value in (observed or {}).items():
            if pins[key] != value: raise ValueError(f"observed {key} differs from lock")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        return [SurfaceViolation("E_AV_TOOLCHAIN_DRIFT", "A7", _path(lock_path), str(exc))]
    return []
def _kani_complete(output, names):
    summary = re.findall(r"Complete\s*-\s*(\d+) successfully verified harness(?:es)?, (\d+) failures?, (\d+) total", output)
    if summary and summary != [(str(len(names)), "0", str(len(names)))]: return False
    chunks = re.split(r"(?im)^\s*(?:checking\s+harness|harness)\s*:?\s+", output)[1:]
    return bool(summary) if not chunks else all(any(re.search(rf"\b{re.escape(n)}\b", c.split("\n")[0]) and "VERIFICATION:- SUCCESSFUL" in c for c in chunks) for n in names)
def strip_tla_comments(text): return re.sub(r"\\\*[^\n]*|\(\*.*?\*\)", " ", text, flags=re.S)
def check_a8_verifier_output_and_argv(inventory, *, verus_output=None, kani_output=None, tlc_output=None,
                                      argv_checks=None, verus_files=None, kani_files=None, tla_files=None):
    errors = []
    def mismatch(tool, reason): errors.append(SurfaceViolation("E_AV_COUNT_MISMATCH", "A8", tool, reason))
    for tool, files, key in (("verus", verus_files, "verus_proofs"), ("kani", kani_files, "kani_harnesses")):
        if files is not None:
            found = [n for p in files for k, n, *_ in _functions(_mask(p.read_text("utf-8"))) if (k == "kani") == (tool == "kani")]
            if sorted(found) != sorted(inventory[key]): mismatch(tool, f"inventory differs {set(found) ^ set(inventory[key])}")
    if tla_files is not None:
        model, cfg = (strip_tla_comments(p.read_text("utf-8")) for p in tla_files)
        for prop in inventory["tla_properties"]:
            if prop not in cfg.split() or not re.search(rf"^{re.escape(prop)}\s*==", model, re.M): mismatch("tlc", f"missing {prop}")
    for tool, output in (("verus", verus_output), ("kani", kani_output), ("tlc", tlc_output)):
        if output is None: continue
        if _INCOMPLETE.search(output): mismatch(tool, "incomplete verification")
        elif tool == "verus":
            if re.findall(r"verification results::\s*(\d+) verified, (\d+) errors?\b", output) != [(str(inventory["expected_verus_verified_count"]), "0")]: mismatch(tool, "unexpected verification summary")
        elif tool == "kani" and (re.search(r"VERIFICATION:-\s*FAILED", output) or not _kani_complete(output, inventory["kani_harnesses"])): mismatch(tool, "missing successful harnesses")
        elif tool == "tlc" and "Model checking completed. No error has been found." not in output: mismatch(tool, "incomplete model check")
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
    errors = check_a1_forbidden_tokens(files) + check_a2_tcb_manifest(files, catalog["tcb_allowlist"]) + check_a3_budgets(files, catalog["budgets"])
    errors += check_a4_kani_reachability(kani, evidence.get("kani_output")) + check_a5_ensures_false_probe(probe_results)
    errors += check_a6_requires_witness(verus, witness_results) + check_a7_toolchain_lock(base / "toolchains.lock.json", observed)
    tla = [base / ("tla/LeaseCommitPoint." + ext) for ext in ("tla", "cfg")]
    errors += check_a8_verifier_output_and_argv(inv, verus_files=verus, kani_files=kani, tla_files=tla, **evidence)
    for key, tool in (("verus_proofs", "verus"), ("kani_harnesses", "kani")):
        if sorted(inv[key]) != sorted(catalog["budgets"][tool]):
            errors.append(SurfaceViolation("E_AV_COUNT_MISMATCH", "A8", tool, "inventory differs from budgets"))
    metrics = dict(verus_files=len(verus), kani_files=len(kani), probes=len(probe_results or []),
                   verus_proofs=len(inv["verus_proofs"]), kani_harnesses=len(inv["kani_harnesses"]))
    return SurfaceAResult(not errors, errors, metrics)
