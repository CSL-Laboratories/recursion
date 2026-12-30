#!/usr/bin/env python3
"""Locked fixer eligibility, explicit receipts, and per-head attempt budget."""
from __future__ import annotations

import dis, gc, hashlib, itertools, json, os, re, subprocess, sys, time, types, uuid

DEVIN_ID, CLAUDE_ID, ACTIONS_ID = 158243242, 209825114, 41898282; MAX_ATTEMPTS = 3
SHA_RE, DIGEST_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?"), re.compile(r"[0-9a-f]{64}")
METADATA_RE = re.compile(r"<!-- devin-review-comment (\{.*?\}) -->")
QUERY = """query($owner:String!, $name:String!, $number:Int!, $cursor:String) {
 repository(owner:$owner, name:$name) { pullRequest(number:$number) {
  reviewThreads(first:100, after:$cursor) {
   pageInfo { hasNextPage endCursor }
   nodes { id isResolved isOutdated comments(first:1) { nodes {
    databaseId author { login __typename } body
   } } }
  }
 } }
}"""

def digest(body: str) -> str: return hashlib.sha256(body.encode()).hexdigest()

def marker(kind: str, data: dict) -> str: return f"<!-- claude-fixer-{kind}:" + json.dumps(data, sort_keys=True, separators=(",", ":")) + " -->"

def records(body: str, kind: str) -> list[dict]:
    found, prefix, pos = [], f"<!-- claude-fixer-{kind}:", 0; plen = len(prefix)
    while (start := body.find(prefix, pos)) != -1:
        end = body.find("-->", start + plen)
        if end == -1: break
        pos = end + 3
        try: value = json.loads(body[start + plen:end].rstrip())
        except ValueError: continue
        if isinstance(value, dict): found.append(value)
    return found

def _strip_result_markers(body: str) -> str:
    prefix, out, pos = "<!-- claude-fixer-result:", [], 0
    while (start := body.find(prefix, pos)) != -1:
        end = body.find("-->", start + len(prefix))
        if end == -1: break
        out.append(body[pos:start]); pos = end + 3
    out.append(body[pos:])
    return "".join(out).strip()

def _group_add(grouped: dict, unhashable: list, key, item) -> None:
    try: grouped.setdefault(key, []).append(item)
    except TypeError: unhashable.append(item)

def _group_by_key(items, key_fn):
    grouped, unhashable = {}, []
    for item in items: _group_add(grouped, unhashable, key_fn(item), item)
    return grouped, unhashable

def _group_get(grouped: dict, unhashable: list, target, key_fn) -> list:
    try: return list(grouped.get(target, ()))
    except TypeError: return [item for item in unhashable if key_fn(item) == target]

def bot(user: dict, login: str, identity: int) -> bool:
    return user.get("login") == login and user.get("type") == "Bot" and user.get("id") == identity

def unique_snapshot(records, field="id", numeric=True):
    """Only type-sensitive equivalent objects may overlap paginated snapshots."""
    unique, signatures = {}, {}
    for record in records:
        identity = record.get(field)
        valid = (type(identity) is int and identity > 0) if numeric else (isinstance(identity, str) and bool(identity))
        if not valid: raise ValueError("snapshot lacks stable identity")
        signature = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if identity in unique and signatures[identity] != signature: raise ValueError("conflicting duplicate snapshot identity")
        unique[identity], signatures[identity] = record, signature
    return list(unique.values())

def review_snapshot(threads, comments):
    """Corroborate the complete review snapshot before any eligibility filter."""
    threads, comments = unique_snapshot(threads, numeric=False), unique_snapshot(comments)
    roots = {}
    for thread in threads:
        nodes = (thread.get("comments") or {}).get("nodes") or []
        if len(nodes) != 1: raise ValueError("thread must expose exactly one root")
        root = nodes[0]
        root_id = root.get("databaseId")
        if type(root_id) is not int or root_id <= 0: raise ValueError("thread root lacks stable identity")
        if root_id in roots: raise ValueError("root belongs to multiple review threads")
        if type(thread.get("isResolved")) is not bool or type(thread.get("isOutdated")) is not bool: raise ValueError("invalid review thread state")
        roots[root_id] = root
    rest_roots = {}
    for comment in comments:
        parent = comment.get("in_reply_to_id")
        if parent is None: rest_roots[comment["id"]] = comment
        elif type(parent) is not int or parent <= 0 or parent not in roots or parent == comment["id"]:
            raise ValueError("reply lacks corroborated root parent")
    if set(roots) != set(rest_roots): raise ValueError("inconsistent GraphQL/REST root presence")
    for root_id, root in roots.items():
        rest = rest_roots[root_id]
        author, user = root.get("author") or {}, rest.get("user") or {}
        kind, login, rest_login = author.get("__typename"), author.get("login"), user.get("login")
        if kind == "Bot" and isinstance(login, str) and isinstance(rest_login, str):
            login, rest_login = login.removesuffix("[bot]"), rest_login.removesuffix("[bot]")
        if (kind not in {"Bot", "User"} or user.get("type") != kind or not isinstance(login, str) or not login or login != rest_login
                or type(user.get("id")) is not int or user["id"] <= 0 or not isinstance(root.get("body"), str) or root["body"] != rest.get("body")):
            raise ValueError("inconsistent GraphQL/REST root identity or body")
        if kind == "Bot" and login == "devin-ai-integration" and not bot(user, "devin-ai-integration[bot]", DEVIN_ID):
            raise ValueError("unverified Devin root identity")
    return threads, comments

def findings(threads: list[dict], comments: list[dict]) -> list[dict]:
    threads, comments = review_snapshot(threads, comments)
    found = []
    for thread in threads:
        if thread.get("isResolved") is not False or thread.get("isOutdated") is not False: continue
        roots = (thread.get("comments") or {}).get("nodes") or []
        if not roots: continue
        root, author = roots[0], (roots[0].get("author") or {})
        if author.get("__typename") != "Bot" or author.get("login") not in {"devin-ai-integration", "devin-ai-integration[bot]"}: continue
        body = str(root.get("body") or "")
        matches = METADATA_RE.findall(body)
        if len(matches) != 1: continue
        try: metadata = json.loads(matches[0])
        except ValueError: continue
        if not isinstance(metadata, dict) or metadata.get("kind") != "bug": continue
        if type(root_id := root.get("databaseId")) is int and root_id > 0:
            found.append({"root": root_id, "fingerprint": digest(body), "thread": str(thread.get("id") or "")})
    return sorted(found, key=lambda item: item["root"])

def observation_roots(threads, comments, history, eligible):
    """Track inactive previously observed roots without making them actionable."""
    threads, comments = review_snapshot(threads, comments)
    eligible = unique_snapshot(eligible, "root")
    tracked = {entry["root"] for comment in history
               if bot(comment.get("user") or {}, "github-actions[bot]", ACTIONS_ID)
               for entry in records(str(comment.get("body") or ""), "observation")
               if type(entry.get("root")) is int and entry["root"] > 0}
    states = {item["root"]: item for item in eligible}
    threads_by_root, rest_by_id = {}, {}
    for thread in threads:
        nodes = (thread.get("comments") or {}).get("nodes") or []
        if nodes and type(rid := nodes[0].get("databaseId")) is int: threads_by_root.setdefault(rid, []).append((thread, nodes[0]))
    for c in comments:
        if type(cid := c.get("id")) is int: rest_by_id.setdefault(cid, []).append(c)
    for root_id in sorted(tracked - set(states)):
        matches, rest = threads_by_root.get(root_id, []), rest_by_id.get(root_id, [])
        if not matches and not rest:
            state, thread_id = ["missing", root_id], ""
        else:
            if len(matches) != 1 or len(rest) != 1: raise ValueError("inconsistent tracked-root presence")
            thread, root = matches[0]
            state, thread_id = ["inactive", root["body"], thread["isResolved"], thread["isOutdated"]], str(thread.get("id") or "")
        states[root_id] = {"root": root_id, "fingerprint": digest(json.dumps(state, separators=(",", ":"))), "thread": thread_id}
    return sorted(states.values(), key=lambda item: item["root"])

def substantive_followup(comment: dict, permission) -> bool:
    # Quoting a prior receipt must not hide a new substantive correction.
    body = _strip_result_markers(str(comment.get("body") or "").strip())
    if not body or re.fullmatch(r"[\s>`]*", body): return False
    user = comment.get("user") or {}
    if bot(user, "devin-ai-integration[bot]", DEVIN_ID):
        # Exclude known analysis metadata; a new bug report or nonempty direct
        # Devin follow-up can reopen an explicit handoff, never mark success.
        matches = METADATA_RE.findall(body)
        if matches:
            try: return any(json.loads(value).get("kind") == "bug" for value in matches)
            except (ValueError, AttributeError): return False
        return not body.startswith("<!--")
    if user.get("type") != "User": return False
    login = str(user.get("login") or "")
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login)) and permission(login) in {"write", "maintain", "admin"}

def observed_replies(replies, permission, prior=()):
    """Preserve exact previously authenticated content; authenticate changes."""
    replies, known, observed = unique_snapshot(replies), {(r["id"], r["author"], r["body"]) for r in prior}, {}
    for comment in replies:
        cid, uid, body = comment.get("id"), (comment.get("user") or {}).get("id"), digest(str(comment.get("body") or ""))
        if (cid, uid, body) not in known and not substantive_followup(comment, permission): continue
        if type(cid) is not int or cid <= 0 or type(uid) is not int or uid <= 0: raise ValueError("meaningful follow-up lacks stable identity")
        entry = {"id": cid, "author": uid, "body": body}
        if cid in observed and observed[cid] != entry: raise ValueError("inconsistent duplicate follow-up snapshot")
        observed[cid] = entry
    return sorted(observed.values(), key=lambda c: (c["id"], c["author"], c["body"]))

def snapshot_token(observed): return digest(json.dumps(observed, sort_keys=True, separators=(",", ":")))
def observation_token(replies, permission): return snapshot_token(observed_replies(replies, permission))
def journal_generation(root, fingerprint, predecessor, observation): return digest(json.dumps([root, fingerprint, predecessor, observation], separators=(",", ":")))

def _is_prim(v) -> bool: t = type(v); return t is str or t is int or t is bool or t is type(None) or t is float or t is bytes or t is range or t is re.Pattern or t is re.RegexFlag
_SAFE_ITERS = (type(iter(())), type(iter([])), type(reversed([])), type(iter(range(0))), type(iter(set())), type(iter({})), type(iter({}.values())), type(iter({}.items())), type(reversed({})), type(reversed({}.values())), type(reversed({}.items())), enumerate, zip, map, filter, reversed, itertools.islice, itertools.chain)
_SAFE_MODS = frozenset({"re", "subprocess", "json", "hashlib", "os", "time", "uuid", "math", "collections", "itertools", "functools", "datetime", "pathlib", "typing"})
_STD_OK = (sys.stdlib_module_names | {"builtins", "nt", "posix"}) - {"unittest", "doctest", "pdb", "bdb", "test"}
_UNSAFE_NAMES = frozenset({"eval", "exec", "globals", "locals", "vars", "getattr", "setattr", "delattr", "breakpoint", "sys", "gc", "inspect", "ctypes", "_getframe"})
_TYPE_META = frozenset({"__dict__", "__weakref__", "__doc__", "__module__", "__qualname__", "__annotations__", "__firstlineno__", "__static_attributes__", "__slots__"})
_BI = (sys.modules["builtins"], sys.modules["builtins"].__dict__)

def _is_std(name) -> bool: return type(name) is str and name.split(".", 1)[0] in _STD_OK
def _is_std_cls(cls) -> bool: return _is_std(m := cls.__module__) and _is_std(type(cls).__module__) and (mod := sys.modules.get(m)) is not None and mod.__dict__.get(cls.__name__) is cls

def _code_info(co):
    names, has_imp = list(co.co_names), any(i.opname == "IMPORT_NAME" for i in dis.get_instructions(co))
    for c in co.co_consts:
        if isinstance(c, types.CodeType): cn, ci = _code_info(c); names.extend(cn); has_imp |= ci
    return names, has_imp

def _safe_mod_attr(av) -> bool:
    if _is_prim(av): return True
    t = type(av)
    if t is types.ModuleType: return _is_std(av.__name__)
    if t is types.FunctionType: return _is_std(av.__module__) and (m := sys.modules.get(av.__module__)) is not None and av.__globals__ is m.__dict__
    if isinstance(av, type): return _is_std_cls(av)
    if t is types.BuiltinFunctionType or t is types.BuiltinMethodType:
        return (s := av.__self__) is None or (type(s) is types.ModuleType and _is_std(s.__name__)) or _is_std(type(s).__module__)
    return t is not list and t is not tuple and t is not set and t is not dict and _is_std(t.__module__)

def _push_code_globals(co, g, stack) -> bool:
    names, has_imp = _code_info(co)
    if has_imp or ((b := g.get("__builtins__")) is not None and b is not _BI[0] and b is not _BI[1]): return True
    for name in names:
        if name.startswith("__") or name in _UNSAFE_NAMES: return True
        if name in g:
            val = g[name]; stack.append(val)
            if type(val) is types.ModuleType and type(val.__name__) is str and val.__name__ in _SAFE_MODS:
                stack.extend(val.__dict__[a] for a in names if a.startswith("_") and a in val.__dict__ and not _safe_mod_attr(val.__dict__[a]))
    return False

def _can_alias(fns, targets) -> bool:
    tids = set()
    for seq in targets:
        if seq is None: continue
        tids.add(id(seq))
        for item in seq:
            tids.add(id(item))
            if isinstance(item, dict): tids.update(id(v) for v in dict.values(item) if not _is_prim(v))
    seen, stack = set(), list(fns)
    while stack:
        if _is_prim(obj := stack.pop()): continue
        if (oid := id(obj)) in tids: return True
        if oid in seen: continue
        seen.add(oid); t = type(obj)
        if t is list or t is tuple or t is set or t is frozenset: stack.extend(x for x in obj if not _is_prim(x))
        elif t is dict: stack.extend(x for kv in dict.items(obj) for x in kv if not _is_prim(x))
        elif t is types.MethodType: stack.extend((obj.__self__, obj.__func__))
        elif t is types.SimpleNamespace: stack.append(obj.__dict__)
        elif any(t is s for s in _SAFE_ITERS): stack.extend(x for x in gc.get_referents(obj) if not _is_prim(x))
        elif t is types.BuiltinFunctionType or t is types.BuiltinMethodType:
            if (s := obj.__self__) is not None and not (type(s) is types.ModuleType and _is_std(s.__name__) and s.__name__ not in _UNSAFE_NAMES): stack.append(s)
        elif t is types.ModuleType:
            if type(obj.__name__) is not str or obj.__name__ not in _SAFE_MODS: return True
            stack.extend(v for k, v in obj.__dict__.items() if type(k) is not str or (not k.startswith("__") and (callable(v) or not k.startswith("_")) and not _safe_mod_attr(v)))
        elif t is type: stack.extend(v for cls in obj.__mro__ if not _is_std_cls(cls) for k, v in cls.__dict__.items() if k not in _TYPE_META and not _is_prim(v))
        elif t is types.CellType:
            try: stack.append(obj.cell_contents)
            except ValueError: return True
        elif t is types.GeneratorType:
            if (fr := obj.gi_frame) is None: continue
            if _push_code_globals(obj.gi_code, fr.f_globals, stack): return True
            skip = (fr, fr.f_globals, fr.f_builtins, fr.f_code, obj.gi_code, fr.f_back)
            stack.extend(r for r in (*gc.get_referents(obj), *gc.get_referents(fr), obj.gi_yieldfrom) if not _is_prim(r) and not any(r is s for s in skip))
        elif t is types.FunctionType:
            if type(mname := obj.__module__) is not str: return True
            if mname in _SAFE_MODS and (mod := sys.modules.get(mname)) is not None and obj.__globals__ is mod.__dict__: stack.append(mod); continue
            for vals in (obj.__defaults__, obj.__kwdefaults__ and obj.__kwdefaults__.values(), obj.__closure__, (obj.__dict__,) if obj.__dict__ else ()): stack.extend(vals or ())
            if _push_code_globals(obj.__code__, obj.__globals__, stack): return True
        else: return True
    return False

def _obs_val(c):
    u, b = c.get("user"), c.get("body")
    return ((u.get("login"), u.get("type"), u.get("id")) if isinstance(u, dict) else u, b, type(b))

def _index_observations(comments, by_root: dict, unhashable: list) -> None:
    for comment in comments:
        if bot(comment.get("user") or {}, "github-actions[bot]", ACTIONS_ID):
            for entry in records(str(comment.get("body") or ""), "observation"): _group_add(by_root, unhashable, entry.get("root"), entry)

def _sync_obs(hist, snap=None, by_root=None, bad=None, need_snap: bool = True):
    if snap is not None and len(hist) >= len(snap) and all(c is sc and _obs_val(c) == sv for c, (sc, sv) in zip(hist, snap)):
        if tail := hist[len(snap):]: _index_observations(tail, by_root, bad); snap.extend((c, _obs_val(c)) for c in tail)
        return snap, by_root, bad
    by_root, bad = {}, []
    _index_observations(hist, by_root, bad)
    return ([(c, _obs_val(c)) for c in hist] if need_snap else None), by_root, bad

def _sync_replies(reps, snap=None, by_parent=None, bad=None, need_snap: bool = True):
    if snap is not None and len(reps) >= len(snap) and all(c is sc and type(p := c.get("in_reply_to_id")) is st and p == sp for c, (sc, sp, st) in zip(reps, snap)):
        if tail := reps[len(snap):]:
            for c in tail: _group_add(by_parent, bad, c.get("in_reply_to_id"), c)
            snap.extend((c, p := c.get("in_reply_to_id"), type(p)) for c in tail)
        return snap, by_parent, bad
    by_parent, bad = _group_by_key(reps, lambda c: c.get("in_reply_to_id"))
    return ([(c, p := c.get("in_reply_to_id"), type(p)) for c in reps] if need_snap else None), by_parent, bad

def _prepare_one(item, entries, item_replies, permission, record):
    journals = {}
    for entry in entries:
        observed, previous = entry.get("observed"), entry.get("previous")
        if (type(entry.get("root")) is not int or not DIGEST_RE.fullmatch(str(entry.get("fingerprint") or ""))
                or not isinstance(observed, list) or not isinstance(previous, str) or (previous and not DIGEST_RE.fullmatch(previous))):
            raise ValueError("malformed observation journal")
        if any(not isinstance(r, dict) or type(r.get("id")) is not int or r["id"] <= 0 or type(r.get("author")) is not int
               or r["author"] <= 0 or not DIGEST_RE.fullmatch(str(r.get("body") or "")) for r in observed):
            raise ValueError("malformed observation entries")
        if sorted(observed, key=lambda r: (r["id"], r["author"], r["body"])) != observed or len({r["id"] for r in observed}) != len(observed):
            raise ValueError("noncanonical observation journal")
        token = snapshot_token(observed)
        generation = journal_generation(item["root"], entry["fingerprint"], previous, token)
        if entry.get("observation") != token or entry.get("generation") != generation: raise ValueError("invalid observation generation")
        if generation in journals and journals[generation] != entry: raise ValueError("inconsistent observation generation")
        journals[generation] = entry
    previous_ids = {entry["previous"] for entry in journals.values() if entry["previous"]}
    if not previous_ids.issubset(journals): raise ValueError("incomplete observation history")
    leaves = set(journals) - previous_ids
    if journals and len(leaves) != 1: raise ValueError("conflicting observation history; human investigation required")
    previous, chain = next(iter(leaves), ""), set()
    # Every accepted node must belong to the single chain, not a hidden cycle.
    cursor = previous
    while cursor:
        if cursor in chain: raise ValueError("cyclic observation history")
        chain.add(cursor); cursor = journals[cursor]["previous"]
    if chain != set(journals): raise ValueError("disconnected observation history")
    observed = observed_replies(item_replies, permission, [r for e in journals.values() for r in e["observed"]])
    token = snapshot_token(observed)
    if not previous or journals[previous]["observation"] != token or journals[previous]["fingerprint"] != item["fingerprint"]:
        generation = journal_generation(item["root"], item["fingerprint"], previous, token)
        record(marker("observation", {"root": item["root"], "fingerprint": item["fingerprint"], "previous": previous,
                                      "generation": generation, "observation": token, "observed": observed}))  # Failure aborts before decisions.
    else: generation = previous
    return {**item, "v": 3, "observation": token, "generation": generation}

def prepare_observations(items, replies, history, permission, record):
    """Durably advance a deterministic chain before relying on observed state."""
    items_seq, hist_seq, rep_seq = type(items) in (list, tuple), type(history) in (list, tuple), type(replies) in (list, tuple)
    inited, may_mut, mutated, prepared = False, False, [False], []
    h_snap = by_root = bad_entries = r_snap = rep_by_parent = bad_rep = None
    def tracked_perm(login): mutated[0] = True; return permission(login)
    def tracked_rec(body): mutated[0] = True; return record(body)
    for item in items:
        if not inited:
            inited = True
            srcs = [permission, record] + ([] if items_seq else [items]) + ([] if hist_seq else [history]) + ([] if rep_seq else [replies])
            may_mut = (hist_seq or rep_seq) and (not items_seq or not hist_seq or not rep_seq or len(items) > 1) and _can_alias(srcs, (history if hist_seq else None, replies if rep_seq else None))
            if hist_seq: h_snap, by_root, bad_entries = _sync_obs(history, need_snap=may_mut)
            if rep_seq and hist_seq: r_snap, rep_by_parent, bad_rep = _sync_replies(replies, need_snap=may_mut)
        elif may_mut and (mutated[0] or not items_seq or not rep_seq):
            mutated[0] = False
            if hist_seq: h_snap, by_root, bad_entries = _sync_obs(history, h_snap, by_root, bad_entries)
            if rep_seq and hist_seq: r_snap, rep_by_parent, bad_rep = _sync_replies(replies, r_snap, rep_by_parent, bad_rep)
        entries = (_group_get(by_root, bad_entries, item["root"], lambda e: e.get("root")) if hist_seq else
                   [e for c in history if bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID)
                    for e in records(str(c.get("body") or ""), "observation") if e.get("root") == item["root"]])
        if rep_seq and (rep_by_parent is None or (not hist_seq and may_mut)): r_snap, rep_by_parent, bad_rep = _sync_replies(replies, r_snap, rep_by_parent, bad_rep, need_snap=may_mut)
        item_replies = (_group_get(rep_by_parent, bad_rep, item["root"], lambda c: c.get("in_reply_to_id")) if rep_seq else
                        [c for c in replies if c.get("in_reply_to_id") == item["root"]])
        prepared.append(_prepare_one(item, entries, item_replies, *( (tracked_perm, tracked_rec) if may_mut else (permission, record) )))
    return prepared

_ORIG_PREPARE_OBSERVATIONS = prepare_observations

def pending_findings(items: list[dict], comments: list[dict], head: str, compare, permission, manual: bool = False) -> list[dict]:
    items_seq, comm_seq, inited, may_mut, compared, pending = type(items) in (list, tuple), type(comments) in (list, tuple), False, False, [False], []
    c_snap = rep_by_parent = bad_rep = None
    def tracked_compare(base, tip): compared[0] = True; return compare(base, tip)
    for item in items:
        if not inited:
            inited = True
            if comm_seq:
                may_mut = (not items_seq or len(items) > 1) and _can_alias((compare,) if items_seq else (compare, items), (comments,))
                c_snap, rep_by_parent, bad_rep = _sync_replies(comments, need_snap=may_mut)
        elif may_mut and (compared[0] or not items_seq):
            compared[0] = False; c_snap, rep_by_parent, bad_rep = _sync_replies(comments, c_snap, rep_by_parent, bad_rep)
        replies = (_group_get(rep_by_parent, bad_rep, item["root"], lambda c: c.get("in_reply_to_id")) if comm_seq else
                   [c for c in comments if c.get("in_reply_to_id") == item["root"]])
        observation, generation = item.get("observation"), item.get("generation")
        if not DIGEST_RE.fullmatch(str(observation or "")) or not DIGEST_RE.fullmatch(str(generation or "")):
            raise ValueError("findings require durable observation context")
        cmp_fn, terminal = (tracked_compare if may_mut else compare), False
        for reply in replies:
            if not bot(reply.get("user") or {}, "claude[bot]", CLAUDE_ID): continue
            for receipt in records(str(reply.get("body") or ""), "result"):
                if (type(receipt.get("v")) is not int or receipt["v"] != 3 or receipt.get("observation") != observation
                        or receipt.get("generation") != generation or type(receipt.get("root")) is not int
                        or receipt.get("root") != item["root"] or receipt.get("fingerprint") != item["fingerprint"]):
                    continue
                base = str(receipt.get("base") or "")
                if not SHA_RE.fullmatch(base): continue
                status, valid = receipt.get("status"), False
                if status == "addressed":
                    commit = str(receipt.get("commit") or "")
                    valid = bool(SHA_RE.fullmatch(commit)) and cmp_fn(base, commit) == "ahead" and cmp_fn(commit, head) in {"ahead", "identical"}
                elif status == "needs-human": valid = cmp_fn(base, head) in {"ahead", "identical"}
                if valid and (status == "addressed" or not manual): terminal = True
        if not terminal: pending.append(item)
    return pending

def _index_terminal_comments(comm_list, need_snap: bool):
    roots_by_id, bad_roots, replies_by_parent, bad_rep, snap = {}, [], {}, [], ([] if need_snap else None)
    for c in comm_list:
        p = c.get("in_reply_to_id"); _group_add(replies_by_parent, bad_rep, p, c)
        if not p: cid = c.get("id"); _group_add(roots_by_id, bad_roots, cid, c)
        elif need_snap: cid = c.get("id")
        if need_snap: snap.append((c, cid, type(cid), p, type(p)))
    return (roots_by_id, bad_roots), (replies_by_parent, bad_rep), snap

def _sync_comm_needed(comm_list, c_snap):
    return len(comm_list) != len(c_snap) or any(c is not sc or type(i := c.get("id")) is not ti or i != si or type(p := c.get("in_reply_to_id")) is not tp or p != sp for c, (sc, si, ti, sp, tp) in zip(comm_list, c_snap))

def terminal_receipts(items, comments, head, compare, permission, history=()):
    """Read-only evidence for captured roots; never changes eligibility or journals."""
    items_seq, comm_seq, hist_seq = type(items) in (list, tuple), type(comments) in (list, tuple), type(history) in (list, tuple)
    fast_obs = hist_seq and prepare_observations is _ORIG_PREPARE_OBSERVATIONS
    inited, may_mut, cb_ran, comments_checked, reports = False, False, [False], False, []
    roots_by_id = bad_roots = replies_by_parent = bad_rep = c_snap = h_snap = by_root = bad_entries = None
    def tracked_perm(login): cb_ran[0] = True; return permission(login)
    def tracked_cmp(base, tip): cb_ran[0] = True; return compare(base, tip)
    def no_journal_write(_): raise ValueError("terminal audit cannot advance observation history")
    p_fn, cmp_fn = permission, compare
    for item in items:
        if not inited:
            inited = True
            fns = [compare, permission] + ([] if fast_obs else [prepare_observations, history]) + ([] if items_seq else [items]) + ([] if comm_seq else [comments])
            may_mut = (comm_seq or fast_obs) and _can_alias(fns, (comments if comm_seq else None, history if fast_obs else None))
            if comm_seq: (roots_by_id, bad_roots), (replies_by_parent, bad_rep), c_snap = _index_terminal_comments(comments, may_mut)
            if fast_obs and comm_seq: h_snap, by_root, bad_entries = _sync_obs(history, need_snap=may_mut)
            if may_mut: p_fn, cmp_fn = tracked_perm, tracked_cmp
        elif may_mut and (cb_ran[0] or not items_seq or not comm_seq):
            cb_ran[0] = False
            if fast_obs and comm_seq: h_snap, by_root, bad_entries = _sync_obs(history, h_snap, by_root, bad_entries)
            if comm_seq:
                comments_checked = False
                if _sync_comm_needed(comments, c_snap): (roots_by_id, bad_roots), (replies_by_parent, bad_rep), c_snap = _index_terminal_comments(comments, True)
        root = item["root"]
        roots = _group_get(roots_by_id, bad_roots, root, lambda c: c.get("id")) if comm_seq else [c for c in comments if c.get("id") == root and not c.get("in_reply_to_id")]
        if (len(roots) != 1 or not bot(roots[0].get("user") or {}, "devin-ai-integration[bot]", DEVIN_ID)
                or digest(str(roots[0].get("body") or "")) != item["fingerprint"]):
            reports.append({"root": root, "status": "root-changed-or-unverified"}); continue
        replies = _group_get(replies_by_parent, bad_rep, root, lambda c: c.get("in_reply_to_id")) if comm_seq else [c for c in comments if c.get("in_reply_to_id") == root]
        if fast_obs and (by_root is None or (not comm_seq and may_mut)): h_snap, by_root, bad_entries = _sync_obs(history, h_snap, by_root, bad_entries, need_snap=may_mut)
        # Reuse the durable journal's exact ID/author/body authentication, just
        # as eligibility does. Permission loss cannot erase unchanged evidence;
        # edits/deletions must advance the journal, which an audit must not do.
        try:
            if fast_obs: observed = _prepare_one(item, _group_get(by_root, bad_entries, root, lambda e: e.get("root")), replies, p_fn, no_journal_write)
            else: cb_ran[0] = True; observed = prepare_observations([item], replies, history, p_fn, no_journal_write)[0]
        except ValueError:
            reports.append({"root": root, "status": "observation-changed-or-unverified"}); continue
        if any(observed.get(key) != item.get(key) for key in ("v", "observation", "generation")):
            reports.append({"root": root, "status": "observation-changed-or-unverified"}); continue
        scoped_src = replies if comm_seq else comments
        if comm_seq:
            if may_mut and cb_ran[0]:
                comments_checked = False
                if _sync_comm_needed(comments, c_snap):
                    (roots_by_id, bad_roots), (replies_by_parent, bad_rep), c_snap = _index_terminal_comments(comments, True)
                    scoped_src = _group_get(replies_by_parent, bad_rep, root, lambda c: c.get("in_reply_to_id"))
            if not comments_checked:
                for comment in comments: bot(comment.get("user") or {}, "claude[bot]", CLAUDE_ID)
                comments_checked = True
        # Restrict this audit to the workflow-captured base. Reuse the existing
        # consumer for identity, schema, full SHA, ancestry and follow-up rules.
        scoped = [{**c, "body": "\n".join(marker("result", r) for r in records(str(c.get("body") or ""), "result")
                  if r.get("base") == item["base"])} if bot(c.get("user") or {}, "claude[bot]", CLAUDE_ID) else c for c in scoped_src]
        if not pending_findings([item], scoped, head, cmp_fn, p_fn, manual=True): status = "verified-addressed"
        elif not pending_findings([item], scoped, head, cmp_fn, p_fn): status = "verified-needs-human"
        elif any("<!-- claude-fixer-result:" in str(c.get("body") or "") for c in replies): status = "invalid-or-superseded"
        else: status = "missing"
        reports.append({"root": root, "status": status})
    return reports

def attempt_key(head: str, items: list[dict]) -> dict:
    return {"head": head, "fingerprint": digest(json.dumps(sorted(items, key=lambda item: item["root"]), sort_keys=True, separators=(",", ":")))}

def attempt_count(comments: list[dict], key: dict) -> int:
    seen = set()
    for comment in comments:
        if not bot(comment.get("user") or {}, "github-actions[bot]", ACTIONS_ID): continue
        for record in records(str(comment.get("body") or ""), "attempt"):
            if any(record.get(k) != value for k, value in key.items()): continue
            run, attempt = str(record.get("run") or ""), str(record.get("attempt") or "")
            if run.isdigit() and int(run) > 0 and attempt.isdigit() and int(attempt) > 0: seen.add((run, attempt))
    return len(seen)

def api(path: str): return json.loads(subprocess.check_output(["gh", "api", path], text=True, stderr=subprocess.PIPE))

def pages(path: str) -> list[dict]:
    result, page = [], 1
    while True:
        batch = api(f"{path}?per_page=100&page={page}")
        if not isinstance(batch, list): raise ValueError("invalid GitHub listing")
        result.extend(batch)
        if len(batch) < 100: return result
        page += 1

def post(repo: str, number: str, body: str) -> None:
    subprocess.check_call(["gh", "api", f"repos/{repo}/issues/{number}/comments", "-f", f"body={body}"], stdout=subprocess.DEVNULL)

def emit(items: list[dict], head: str, reason: str = "") -> None:
    context, ids, thread_ids = [{**item, "base": head} for item in items], [item["root"] for item in items], [item["thread"] for item in items]
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"attempt_key={head}:{attempt_key(head, items)['fingerprint']}\nskip={'false' if items else 'true'}\n"
                     f"comment_ids={json.dumps(ids)}\nthread_ids={json.dumps(thread_ids)}\n"
                     f"receipt_context={json.dumps(context, separators=(',', ':'))}\nreason={reason}\n")
    print(json.dumps(ids))

def live_state(repo: str, number: str, head: str, history=None, record=None) -> tuple[list[dict], list[dict]]:
    owner, name = repo.split("/")
    threads, cursor = [], None
    while True:
        args = ["gh", "api", "graphql", "-f", f"query={QUERY}", "-f", f"owner={owner}", "-f", f"name={name}", "-F", f"number={number}"]
        if cursor: args += ["-f", f"cursor={cursor}"]
        page = json.loads(subprocess.check_output(args, text=True))["data"]["repository"]["pullRequest"]["reviewThreads"]
        threads.extend(page["nodes"])
        if not page["pageInfo"]["hasNextPage"]: break
        next_cursor = page["pageInfo"]["endCursor"]
        if not next_cursor or next_cursor == cursor: raise ValueError("invalid thread cursor")
        cursor = next_cursor
    comparisons, permissions = {}, {}
    def compare(base, tip):
        key = (base, tip)
        if key not in comparisons:
            try: comparisons[key] = api(f"repos/{repo}/compare/{base}...{tip}")["status"]
            except subprocess.CalledProcessError as error:
                # A nonexistent/non-comparable SHA invalidates only this receipt.
                # Authentication, rate-limit, transport and server errors still abort.
                if not re.search(r"\(HTTP (?:404|422)\)", str(error.stderr or "")): raise
                comparisons[key] = "invalid"
        return comparisons[key]
    def permission(login):
        if login not in permissions: permissions[login] = api(f"repos/{repo}/collaborators/{login}/permission")["permission"]
        return permissions[login]
    threads, review_comments = review_snapshot(threads, pages(f"repos/{repo}/pulls/{number}/comments"))
    eligible = findings(threads, review_comments)
    history = unique_snapshot(pages(f"repos/{repo}/issues/{number}/comments") if history is None else history)
    states = observation_roots(threads, review_comments, history, eligible)
    observed = prepare_observations(states, review_comments, history, permission, record or (lambda body: post(repo, number, body)))
    eligible_ids = {item["root"] for item in eligible}
    roots = [item for item in observed if item["root"] in eligible_ids]
    return (pending_findings(roots, review_comments, head, compare, permission, False),
            pending_findings(roots, review_comments, head, compare, permission, True))

def label_event_id(events: list[dict]) -> int:
    relevant = [e for e in unique_snapshot(events) if e.get("event") in {"labeled", "unlabeled"}
                and (e.get("label") or {}).get("name") == "ci:full" and type(e.get("id")) is int]
    latest = max(relevant, key=lambda e: e["id"], default={})
    return latest.get("id", 0) if latest.get("event") == "labeled" else 0

def ci_label_decision(events, comments, head=None):
    comments, events = unique_snapshot(comments), unique_snapshot(events)
    relevant = sorted((e for e in events if e.get("event") in {"labeled", "unlabeled"}
        and (e.get("label") or {}).get("name") == "ci:full" and type(e.get("id")) is int), key=lambda e: e["id"])
    if not relevant: return "allow"
    latest = relevant[-1]
    if latest["event"] == "labeled": return "present"
    prior = next((e for e in reversed(relevant[:-1]) if e["event"] == "labeled"), {})
    proven = bot(latest.get("actor") or {}, "github-actions[bot]", ACTIONS_ID) and any(
        bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID)
        and any(type(r.get("event")) is int and r["event"] == prior.get("id")
                for r in records(str(c.get("body") or ""), "ci-invalidated")) for c in comments)
    observed = [r for c in comments if bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID)
                for r in records(str(c.get("body") or ""), "ci-removal")
                if r.get("event") == latest["id"] and SHA_RE.fullmatch(str(r.get("head") or ""))]
    if head and observed and all(r["head"] != head for r in observed): return "allow"
    return "allow" if proven else "preserve-human-removal"

def known_label_rejection(error):
    """Only an explicit server rejection proves this POST did not mutate."""
    if not isinstance(error, subprocess.CalledProcessError): return None
    match = re.search(r"\(HTTP (400|401|403|404|409|422|429)\)", str(error.stderr or ""))
    return int(match.group(1)) if match else None

def begin_ci_intent(repo, number, head, events, post_comment):
    """Persist uncertainty before mutation; intent alone is never ownership."""
    after = max((e["id"] for e in unique_snapshot(events) if type(e.get("id")) is int
                 and e.get("event") in {"labeled", "unlabeled"} and (e.get("label") or {}).get("name") == "ci:full"), default=0)
    intent = {"head": head, "nonce": uuid.uuid4().hex, "after": after}
    post_comment(repo, number, marker("ci-intent", intent))
    return intent

def pending_ci_intent(events, comments, head=None, permission=None):
    comments, events, confirmations = unique_snapshot(comments), unique_snapshot(events), set()
    # This command acknowledges uncertainty only. It never proves label ownership.
    if SHA_RE.fullmatch(str(head or "")) and permission is not None:
        for comment in comments:
            user, body = comment.get("user") or {}, comment.get("body")
            if user.get("type") != "User" or not isinstance(body, str): continue
            match = re.fullmatch(r"/claude-fixer reconcile-label ([0-9a-f]{32}) ([0-9a-f]{40}(?:[0-9a-f]{24})?)", body)
            login = str(user.get("login") or "")
            if match and match[2] == head and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login) and permission(login) in {"write", "maintain", "admin"}:
                confirmations.add(match[1])
    trusted = [c for c in comments if bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID)]
    rejected = {r.get("nonce") for c in trusted for r in records(str(c.get("body") or ""), "ci-rejected") if r.get("status") in {400, 401, 403, 404, 409, 422, 429}}
    owned = {r.get("nonce") for c in trusted for r in records(str(c.get("body") or ""), "ci-owned") if SHA_RE.fullmatch(str(r.get("head") or "")) and type(r.get("event")) is int and r["event"] > 0}
    for comment in trusted:
        for intent in records(str(comment.get("body") or ""), "ci-intent"):
            nonce, after = intent.get("nonce"), intent.get("after")
            if not re.fullmatch(r"[0-9a-f]{32}", str(nonce or "")) or not SHA_RE.fullmatch(str(intent.get("head") or "")) or type(after) is not int or after < 0: continue
            superseded = any(type(e.get("id")) is int and e["id"] > after and e.get("event") == "unlabeled" and bool(comment.get("created_at"))
                             and str(e.get("created_at") or "") > str(comment["created_at"]) and (e.get("label") or {}).get("name") == "ci:full" for e in events)
            rollback_events = {r["event"] for c in trusted for r in records(str(c.get("body") or ""), "ci-invalidated") if r.get("nonce") == nonce and type(r.get("event")) is int and r["event"] > after}
            rolled_back = any(type(e.get("id")) is int and e.get("event") == "unlabeled" and (e.get("label") or {}).get("name") == "ci:full"
                              and bot(e.get("actor") or {}, "github-actions[bot]", ACTIONS_ID) and any(e["id"] > event_id for event_id in rollback_events) for e in events)
            if nonce not in owned and nonce not in rejected and nonce not in confirmations and not superseded and not rolled_back: return nonce
    return None

def record_ci_ownership(repo, number, head, before_id, writer, get_pages, post_comment, proof=None, intent=None, sleep=None):
    # Bound immediate event visibility retries. A later invocation must not
    # infer attribution from a PAT actor: its durable intent stays uncertain.
    sleep = sleep or time.sleep
    for attempt in range(3):
        if attempt: sleep(1 << (attempt - 1))
        events = get_pages(f"repos/{repo}/issues/{number}/events")
        current = label_event_id(events)
        if current: break
    if current and current == before_id: return False  # Pre-existing labels are not ours.
    event = next((e for e in events if e.get("id") == current), {})
    if not current or (event.get("actor") or {}).get("login") != writer:
        raise ValueError("ci:full ownership unknown; manually remove/re-add ci:full to reconcile")
    if proof is not None: proof.append(current)
    receipt = {"head": head, "event": current}
    if intent is not None: receipt["nonce"] = intent["nonce"]
    post_comment(repo, number, marker("ci-owned", receipt))
    return True

def rollback_ci_event(repo, number, event_id, get_pages, delete):
    if event_id and label_event_id(get_pages(f"repos/{repo}/issues/{number}/events")) == event_id: delete(repo, number); return True
    return False

def delete_label(repo, number):
    subprocess.check_call(["gh", "api", "-X", "DELETE", f"repos/{repo}/issues/{number}/labels/ci:full"], stdout=subprocess.DEVNULL)

def revoke_owned_ci(repo, number, head, get_pages=None, delete=None, post_comment=None):
    get_pages, delete = get_pages or pages, delete or delete_label
    comments, current = unique_snapshot(get_pages(f"repos/{repo}/issues/{number}/comments")), label_event_id(get_pages(f"repos/{repo}/issues/{number}/events"))
    if not current: return False
    owned = any(bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID)
                and any(SHA_RE.fullmatch(str(r.get("head") or "")) and type(r.get("event")) is int and r["event"] == current
                        for r in records(str(c.get("body") or ""), "ci-owned")) for c in comments)
    if owned:
        # GitHub has no compare-and-delete: a human relabel between this check
        # and DELETE is an unavoidable micro-race, not an atomic guarantee.
        # Invalidate before deletion: a failed delete remains retryable and a
        # later clear cannot get stuck behind a stale checked READY generation.
        (post_comment or post)(repo, number, marker("ci-invalidated", {"head": head, "event": current}))
        delete(repo, number)
    return owned

def exhausted_attempt_id(comments, head):
    groups = {}
    for comment in comments:
        cid = comment.get("id")
        if type(cid) is not int or cid <= 0 or not bot(comment.get("user") or {}, "github-actions[bot]", ACTIONS_ID): continue
        for record in records(str(comment.get("body") or ""), "attempt"):
            fingerprint, run, attempt = str(record.get("fingerprint") or ""), str(record.get("run") or ""), str(record.get("attempt") or "")
            if record.get("head") != head or not DIGEST_RE.fullmatch(fingerprint) or not run.isdigit() or int(run) <= 0 or not attempt.isdigit() or int(attempt) <= 0: continue
            group = groups.setdefault(fingerprint, {})
            key = (run, attempt)
            group[key] = min(cid, group.get(key, cid))
    return max((sorted(group.values())[MAX_ATTEMPTS - 1] for group in groups.values() if len(group) >= MAX_ATTEMPTS), default=0)

def latest_pause_id(comments: list[dict], head: str) -> int:
    ids = []
    for comment in comments:
        if not bot(comment.get("user") or {}, "github-actions[bot]", ACTIONS_ID): continue
        body = str(comment.get("body") or "")
        if (any(r.get("head") == head and DIGEST_RE.fullmatch(str(r.get("fingerprint") or "")) for r in records(body, "paused"))
                or any(r.get("head") == head and type(r.get("event")) is int and r["event"] > 0 for r in records(body, "ci-invalidated"))
                or f"<!-- claude-fixer-loop-cap:{head} -->" in body):
            value = comment.get("id")
            if type(value) is int and value > 0: ids.append(value)
    return max([exhausted_attempt_id(comments, head), *ids])

def latest_ready_check(comments, head, pause):
    return max((c["id"] for c in comments if type(c.get("id")) is int and c["id"] > pause
        and bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID)
        and any(r.get("head") == head and r.get("pause") == pause for r in records(str(c.get("body") or ""), "ci-checked"))), default=0)

def readiness_blocked(repo: str, number: str, head: str, comments: list[dict], read_api=None, record=None) -> bool:
    """Reconcile and durably record observations before declaring readiness."""
    pr = (read_api or api)(f"repos/{repo}/pulls/{number}")
    if (pr.get("state") != "open" or pr.get("draft") is not False or (pr.get("head") or {}).get("sha") != head
            or ((pr.get("head") or {}).get("repo") or {}).get("full_name") != repo): return True
    # READY concerns all unsettled findings, not merely automatic retry budget.
    # The second view retains needs-human handoffs but excludes verified fixes.
    _, unresolved = live_state(repo, number, head, history=comments, record=record)
    return bool(unresolved)

def main() -> None:
    repo, number, head = (os.environ[k] for k in ("REPO", "PR_NUMBER", "FIXER_HEAD_SHA"))
    if not SHA_RE.fullmatch(head): raise ValueError("unsafe head")
    manual = os.environ.get("MANUAL_RETRY") == "true"
    automatic, unresolved = live_state(repo, number, head)
    if unresolved:
        pr = api(f"repos/{repo}/pulls/{number}")
        if pr.get("state") != "open" or (pr.get("head") or {}).get("sha") != head or ((pr.get("head") or {}).get("repo") or {}).get("full_name") != repo:
            emit([], head, "stale-head"); return
        revoke_owned_ci(repo, number, head)
    items = unresolved if manual else automatic
    if not items: emit([], head, "no-pending-findings"); return
    count = os.environ["LOOP_COMMIT_COUNT"]
    if not re.fullmatch(r"0|[1-9][0-9]*", count): raise ValueError("invalid loop commit count")
    comments = pages(f"repos/{repo}/issues/{number}/comments")
    if int(count) >= 8:
        pause = f"<!-- claude-fixer-loop-cap:{head} -->"
        if not any(bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID) and pause in str(c.get("body") or "") for c in comments):
            post(repo, number, pause + "\nClaude PR Fixer paused: eight or more Claude commits since the last human commit (or a PR commit listing at GitHub's 250-commit limit) and pending Devin findings. A human needs to inspect them; a human commit resets this guard, except on a PR with 250+ commits. Manual retry does not bypass it.")
        emit([], head, "loop-commit-limit"); return
    key = attempt_key(head, items)
    if not manual and attempt_count(comments, key) >= MAX_ATTEMPTS:
        pause = marker("paused", key)
        if not any(bot(c.get("user") or {}, "github-actions[bot]", ACTIONS_ID) and pause in str(c.get("body") or "") for c in comments):
            post(repo, number, pause + "\nClaude PR Fixer paused after three automatic attempts on this head and unchanged findings. Attempts include runs stopped by workflow validation before model execution. After activation, an authorized manual devin-review-fix workflow dispatch can retry; a new head or changed findings resets this budget. The eight-commit guard still applies.")
        emit([], head, "attempt-limit"); return
    if not manual:
        run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
        if not run.isdigit() or not attempt.isdigit(): raise ValueError("invalid run identity")
        # This is an attempt reservation, not success. Under the shared PR lock,
        # a failed post aborts before any model work and no later step can run.
        post(repo, number, marker("attempt", {**key, "run": run, "attempt": attempt}))
    emit(items, head)

if __name__ == "__main__": main()
