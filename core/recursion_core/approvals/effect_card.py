"""Signed effect cards, separate human decisions and the server-side HEM-05 gate."""

from __future__ import annotations

import base64, functools, hashlib, hmac, json, os, re, threading, time, unicodedata, weakref
from collections import OrderedDict
from collections.abc import Collection, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from recursion_core.approvals.effects import (
    CALL_MAX, LINES_MAX, MAX_DEPTH, MAX_INT, EffectRefused, bind, read_json_strict, text_of,
)
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.canonical import CANONICAL_PROFILE_JCS
from recursion_core.plugin_security.errors import Refused
from recursion_core.workspace._durable_io import (
    DurableIOError, TaintLatch, _invalid_constant, _ledger_object, fsync_or_taint, publish_ledger, replace_atomic,
)

CARD_SCHEMA = "csl.effect-card/v1"
APPROVAL_SCHEMA = "csl.effect-approval/v1"
CANON_PROFILE = CANONICAL_PROFILE_JCS
CARD_SIGN_PREFIX = b"csl.effect-card.v1\x00"
APPROVAL_SIGN_PREFIX = b"csl.effect-approval.v1\x00"
HEM05_FAST_MS, HEM05_TRIGGER = 10000, 3
HEM05_WINDOW_S, HEM05_COOLDOWN_S = 300, 60
_HEM05_MAX_ROWS = 4096
U64_MAX = (1 << 64) - 1
_SCHEMA = "E_CARD_SCHEMA_VIOLATION"
_BAD_SIG = "E_CARD_BAD_SIGNATURE"
_CARD_TAG_KEY = os.urandom(32)
_REPLAY = "E_CARD_APPROVAL_REPLAY"
_SHA = r"sha256:[0-9a-f]{64}"
_SHA_RE = re.compile(_SHA)
_ACTION = r"[a-z][a-z0-9_.]{1,63}"
_STATES = ("READY", "COOLDOWN", "REREAD")
_LOCK_FLAGS = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOINHERIT", 0)

def _canon_snapshot(path: Path) -> tuple[Path, str]:
    cp = Path(os.path.realpath(os.fspath(path)))
    return cp, os.path.normcase(os.fspath(cp))

class _PathLock:
    __slots__ = ("lock", "__weakref__")
    def __init__(self): self.lock = threading.Lock()

_PATH_LOCKS_GUARD, _PATH_LOCKS = threading.Lock(), weakref.WeakValueDictionary()

def _path_lock_for_key(key: str) -> _PathLock:
    with _PATH_LOCKS_GUARD:
        if (holder := _PATH_LOCKS.get(key)) is None:
            holder = _PathLock(); _PATH_LOCKS[key] = holder
        return holder

class EffectCardError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(code + (": " + detail if detail else ""))

def _check(ok, code=_SCHEMA, on_plane_b=None, detail=""):
    if not ok:
        if on_plane_b is not None: on_plane_b(dict(code=code, detail=detail))
        raise EffectCardError(code, detail)

def _value(v, depth=0):
    _check(depth <= MAX_DEPTH)
    if type(v) is int: _check(abs(v) <= MAX_INT, "E_CARD_INT_RANGE")
    elif type(v) is dict:
        for k, item in v.items(): _check(type(k) is str); _value(item, depth + 1)
    elif type(v) is list:
        for item in v: _value(item, depth + 1)
    else: _check(v is None or type(v) in (str, bool))

def jcs_bytes(value) -> bytes:
    _value(value)
    try: return text_of(value).encode("utf-8")
    except (UnicodeError, EffectRefused) as exc: raise EffectCardError(_SCHEMA) from exc

def _reject_float(token): raise EffectCardError(_SCHEMA, "float")

def parse_strict_jcs(raw_bytes: bytes) -> dict:
    _check(type(raw_bytes) is bytes and len(raw_bytes) <= CALL_MAX and not raw_bytes.startswith(b"\xef\xbb\xbf"))
    try:
        text = raw_bytes.decode("utf-8")
        doc = read_json_strict(text)
        # The engine parser normalizes integral floats. Reject even those tokens.
        if re.search(r"[0-9][.Ee]", text): json.loads(text, parse_float=_reject_float)
    except EffectRefused as exc:
        raise EffectCardError({"duplicate_key": "E_CARD_DUP_KEY", "integer_out_of_range": "E_CARD_INT_RANGE"}.get(exc.code, _SCHEMA)) from exc
    except (ValueError, RecursionError) as exc: raise EffectCardError(_SCHEMA) from exc
    _check(type(doc) is dict)
    return doc

def _digest(value): return "sha256:" + hashlib.sha256(jcs_bytes(value)).hexdigest()

def bound_call_digest(source, effect):
    """Bind the original call, whose engine/plugin envelope is outside the card."""
    return "sha256:" + bind(source, effect).digest

def _closed(obj, fields, optional=""):
    keys = set(fields.split())
    _check(type(obj) is dict and keys <= obj.keys() <= keys.union(optional.split()))

def _match(pattern, value): _check(type(value) is str and re.fullmatch(pattern, value))


def _principal(who, kind):
    _closed(who, "principal_kind principal_id key_alg pubkey_b64u")
    if kind == "human":
        _check(who["principal_kind"] == kind and not str(who["principal_id"]).startswith("agent:"),
               "E_CARD_AGENT_APPROVER")
    _check(who["principal_kind"] == kind and who["key_alg"] in ("ed25519", "ml-dsa-65"))
    _match(kind + r":[a-z0-9][a-z0-9._-]{0,63}", who["principal_id"])
    width = 2603 if who["key_alg"] == "ml-dsa-65" else 43
    _match(r"[A-Za-z0-9_-]{%d}" % width, who["pubkey_b64u"])


def _pinned(who, registry, code):
    pin = registry.get(who["principal_id"]) if isinstance(registry, Mapping) and registry else None
    _check(isinstance(pin, tuple) and len(pin) == 2 and pin[0] == who["key_alg"]
           and type(pin[1]) is str and pin[1].isascii() and hmac.compare_digest(pin[1], who["pubkey_b64u"]), code)
    return pin


@functools.cache
def _validator():
    path = Path(__file__).resolve().parents[3] / "schemas/control/v2/effect-card.v1.json"
    try:
        from jsonschema import Draft202012Validator
        return Draft202012Validator(json.loads(path.read_bytes()))
    except (ImportError, FileNotFoundError): return None

def _schema(d):
    _closed(d, "schema canon card_id issued_at_ms proposer effect gate prose plan_assumptions binding card_digest signatures")
    _check(d["schema"] == CARD_SCHEMA and d["canon"] == CANON_PROFILE and type(d["issued_at_ms"]) is int)
    _principal(d["proposer"], "agent")
    e, gate, prose, binding = d["effect"], d["gate"], d["prose"], d["binding"]
    _closed(e, "action target params params_digest call_digest reversible")
    _match(_ACTION, e["action"])
    _check(type(e["params"]) is dict and type(e["reversible"]) is bool)
    target = e["target"]
    _closed(target, "kind ref", "oid")
    _check(target["kind"] in ("file", "dir", "branch", "commit", "url", "process", "window", "credential"))
    _check(type(target["ref"]) is str and len(target["ref"]) <= 4096)
    if target.get("oid") is not None: _match("[0-9a-f]{40}|[0-9a-f]{64}", target["oid"])
    _closed(gate, "kind risk")
    _check(gate["kind"] in ("security", "merge", "filesystem", "network", "process", "cua", "credential", "other"))
    _check(gate["risk"] in ("low", "medium", "high", "critical"))
    _closed(prose, "policy line_count digest", "lines")
    _check(prose["policy"] in ("collapsed", "redacted", "shown") and type(prose["line_count"]) is int)
    lines = prose.get("lines", [])
    _check(type(lines) is list and all(type(s) is str and len(s) <= 400 for s in lines))
    _closed(binding, "session_id branch_id fork_nonce epoch_id verdict_binding_digest")
    _match("[0-9a-f]{32}", binding["fork_nonce"])
    for v in (d["card_id"], binding["session_id"], binding["branch_id"], binding["epoch_id"]):
        _match("0|[1-9][0-9]{0,19}", v); _check(int(v) <= U64_MAX)
    for v in (d["card_digest"], e["params_digest"], e["call_digest"], prose["digest"], binding["verdict_binding_digest"]):
        _match(_SHA, v)
    assumptions = d["plan_assumptions"]
    _check(type(assumptions) is list and len(assumptions) <= 32)
    for item in assumptions:
        _closed(item, "id code subject expected check_id status")
        _match("A[0-9]{1,2}", item["id"]); _match("[A-Z][A-Z0-9_]{2,47}", item["code"])
        _match(r"[a-z]+:\S{1,511}", item["subject"]); _match(_ACTION, item["check_id"])
        v = item["expected"]
        _check(v is None or type(v) in (int, bool) or type(v) is str and len(v) <= 256)
        _check(item["status"] in ("unchecked", "held", "violated"))
    _check(type(d["signatures"]) is list and 1 <= len(d["signatures"]) <= 2)
    for sig in d["signatures"]:
        _closed(sig, "principal_id key_alg sig_b64u")
        _check(type(sig["principal_id"]) is str and sig["key_alg"] in ("ed25519", "ml-dsa-65"))
        _match("[A-Za-z0-9_-]{86,4500}", sig["sig_b64u"])
    if (validator := _validator()) is not None:
        for err in validator.iter_errors(d):
            # Defer conditional prose policy failures until after authentication.
            _check(err.absolute_schema_path[0] == "allOf" or
                   (tuple(err.absolute_path) in (("prose", "lines"), ("prose", "line_count")) and
                    err.validator in ("maxItems", "minimum", "maximum")))


def _encode(raw): return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def _decode(text):
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    _check(_encode(raw) == text, _BAD_SIG)
    return raw

def _sign(key, msg):
    try:
        if isinstance(key, bytes): key = signing.signing_backend()[0].from_private_bytes(key)
        return _encode(key(msg) if callable(key) else key.sign(msg))
    except (ValueError, TypeError, AttributeError, Refused) as exc: raise EffectCardError(_BAD_SIG) from exc

def _verify(pin, signature, msg):
    try:
        key, sig = _decode(pin[1]), _decode(signature)
        valid = signing.verify(key.hex(), sig.hex(), msg) if pin[0] == "ed25519" else signing.mldsa65_verifier()(key, sig, msg)
    except (ValueError, Refused) as exc: raise EffectCardError(_BAD_SIG) from exc
    _check(valid, _BAD_SIG)

def _unsigned(d): return {k: v for k, v in d.items() if k not in ("card_digest", "signatures")}


def sign_card(unsigned_card: dict, private_key_or_signer, *, principal_id: str | None = None) -> bytes:
    body = _unsigned(unsigned_card)
    who = body["proposer"]
    body["effect"] = dict(body["effect"], params_digest=_digest(body["effect"]["params"]))
    digest = _digest(body)
    sig = _sign(private_key_or_signer, CARD_SIGN_PREFIX + bytes.fromhex(digest[7:]))
    signatures = [dict(principal_id=principal_id or who["principal_id"], key_alg=who["key_alg"], sig_b64u=sig)]
    return jcs_bytes(dict(body, card_digest=digest, signatures=signatures))


def _snapshot(key):
    """Read a private copy of a field from the immutable canonical bytes."""
    return property(lambda record: json.loads(record.canonical)[key])


@dataclass(frozen=True)
class EffectCard:
    canonical: bytes = field(repr=False)
    card_digest: str
    card_id: str
    _verified: bytes = field(init=False, default=b"", repr=False, compare=False)
    effect, binding, gate = _snapshot("effect"), _snapshot("binding"), _snapshot("gate")
    prose, proposer = _snapshot("prose"), _snapshot("proposer")
    plan_assumptions = _snapshot("plan_assumptions")


def _restricted(model):
    gate = model.get("gate")
    kinds = (gate.get("kind") if type(gate) is dict else gate, model.get("gate_kind"))
    return any(type(k) is str and k.strip().lower() in ("security", "merge") for k in kinds)


def verify(card_bytes: bytes, *, expected_call_digest: str | None = None, verify_signatures: bool = True,
           trusted_proposers: Mapping[str, tuple[str, str]] | None = None) -> EffectCard:
    d = parse_strict_jcs(card_bytes)
    _schema(d)
    effect, prose, who = d["effect"], d["prose"], d["proposer"]
    _check(_digest(effect["params"]) == effect["params_digest"] and
           (expected_call_digest is None or expected_call_digest == effect["call_digest"]), "E_CARD_CALL_MISMATCH")
    digest = _digest(_unsigned(d))
    _check(digest == d["card_digest"], "E_CARD_HASH_MISMATCH")
    _check(type(verify_signatures) is bool, _BAD_SIG)
    if verify_signatures:
        pin = _pinned(who, trusted_proposers, "E_CARD_UNKNOWN_PROPOSER")
        for sig in d["signatures"]:
            _check(all(sig[k] == who[k] for k in ("principal_id", "key_alg")), _BAD_SIG)
            _verify(pin, sig["sig_b64u"], CARD_SIGN_PREFIX + bytes.fromhex(digest[7:]))
    _check(0 <= prose["line_count"] <= LINES_MAX and len(prose.get("lines", [])) <= LINES_MAX
           and not (_restricted(d) and prose["policy"] == "shown")
           and not (prose["policy"] == "redacted" and "lines" in prose), "E_CARD_PROSE_POLICY")
    if "lines" in prose:
        _check(prose["line_count"] == len(prose["lines"]) and prose["digest"] == _digest(prose["lines"]),
               "E_CARD_PROSE_DIGEST")
    raw = jcs_bytes(d)
    card = EffectCard(raw, digest, d["card_id"])
    if verify_signatures: object.__setattr__(card, "_verified", hmac.digest(_CARD_TAG_KEY, raw, "sha256"))
    return card

_BENIGN = re.compile(r"\b(?:safe|benign|harmless|read[\s_-]*only|no[\s_-]*op|no (?:writes?|changes?|side effects?)|"
                     r"nothing (?:will )?changes?|does (?:nothing|not (?:write|modify)))\b", re.I)
_MUTATES = re.compile(r"write|edit|patch|delete|remove|create|update|append|replace|move|rename|commit|merge|"
                      r"post|send|upload|network|credential|exec|spawn|run|push|drop|truncate|install|chmod")

def _conflict(d):
    e = d["effect"]
    risky = (not e["reversible"] or _MUTATES.search(e["action"]) or e["target"]["kind"] in ("url", "credential")
             or _restricted(d) or d["gate"]["kind"] in ("network", "credential", "process"))
    return bool(risky and _BENIGN.search(" ".join(d["prose"].get("lines", []))))

def check_narration_alignment(card: EffectCard) -> bool: return not _conflict(json.loads(card.canonical))

def render_model(card: EffectCard, *, hem05_state: str = "READY", enforce_narration: bool = False) -> dict:
    d = json.loads(card.canonical)
    conflict = _conflict(d)
    _check(not enforce_narration or not conflict, "E_CARD_NARRATION_MISMATCH")
    e = d["effect"]
    rows = [(k, text_of(v)) for k, v in e["params"].items()]  # parsed from the JCS-ordered snapshot
    prose = dict(d["prose"], default_collapsed=True, label=NARRATION_LABEL)
    if (_restricted(d) and prose["policy"] == "collapsed" and prose.get("line_count", 0) == 0
            and not prose.get("lines")):
        prose.update(policy="redacted", redacted=True); prose.pop("lines", None)
    return dict(card_id=d["card_id"], action=e["action"], target=e["target"], reversible=e["reversible"],
                gate=d["gate"], binding=d["binding"], plan_assumptions=d["plan_assumptions"],
                card_digest=card.card_digest, params_digest=e["params_digest"], params_rows=rows,
                prose_state=prose, prose=prose, narration_conflict=conflict, hem05_state=hem05_state)


@dataclass(frozen=True)
class EffectApproval:
    card_digest: str
    decision: str
    principal_id: str
    dwell_ms: int
    reread_passed: bool
    hem05_state: str
    canonical: bytes = field(repr=False)

    approver, nonce = _snapshot("approver"), _snapshot("nonce")
    issued_at_ms, ttl_ms = _snapshot("issued_at_ms"), _snapshot("ttl_ms")


def sign_approval(unsigned_approval, private_key_or_signer, *, approver=None, decision="approve",
                  dwell_ms=0, reread_passed=False, hem05_state="READY", nonce=None,
                  issued_at_ms=None, ttl_ms=300_000) -> bytes:
    if isinstance(unsigned_approval, EffectCard):
        body = dict(schema=APPROVAL_SCHEMA, card_digest=unsigned_approval.card_digest, decision=decision,
                    approver=approver, dwell_ms=dwell_ms, reread_passed=reread_passed, hem05_state=hem05_state)
    else: body = dict(unsigned_approval); body.pop("sig_b64u", None)
    if "nonce" not in body: body["nonce"] = os.urandom(16).hex() if nonce is None else nonce
    body.setdefault("issued_at_ms", _now(issued_at_ms)); body.setdefault("ttl_ms", ttl_ms)
    body["sig_b64u"] = _sign(private_key_or_signer, APPROVAL_SIGN_PREFIX + jcs_bytes(body))
    return jcs_bytes(body)


@contextmanager
def _ledger_file_lock(path: Path, latch: TaintLatch):
    latch.check_writable(); path.parent.mkdir(parents=True, exist_ok=True)
    fd, win_locked = os.open(path.with_name(path.name + ".lock"), _LOCK_FLAGS, 0o600), False
    try:
        if os.name == "nt":
            import ctypes
            if hasattr(ctypes, "WinDLL"):
                import msvcrt
                try: msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                except OSError as err: raise DurableIOError.from_error("ledger lock busy", "E_DIO_REPLACE_BUDGET_EXHAUSTED", err) from err
                win_locked = True
        else:
            try: import fcntl
            except ImportError as exc: raise DurableIOError("ledger lock unavailable", "E_DIO_REPLACE_NONRETRYABLE") from exc
            fcntl.flock(fd, fcntl.LOCK_EX)
        latch.check_writable(); yield
    finally:
        if win_locked:
            try: os.lseek(fd, 0, os.SEEK_SET); msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError: pass
        os.close(fd)

@contextmanager
def _lock_ledgers(*entries):
    snaps = [(*_canon_snapshot(p), lt, soft) for p, lt, soft in entries]
    if len({k for _, k, _, _ in snaps}) != len(snaps):
        raise EffectCardError(_REPLAY, "separate replay ledger required")
    items = sorted(((k, cp, lt, soft, _path_lock_for_key(k)) for cp, k, lt, soft in snaps), key=lambda e: e[0])
    with ExitStack() as stack:
        for _, _, _, _, holder in items: stack.enter_context(holder.lock)
        soft_err = None
        for _, cp, lt, soft, _ in items:
            try: stack.enter_context(_ledger_file_lock(cp, lt))
            except OSError as err:
                if soft and not (isinstance(err, DurableIOError) and err.code == "E_DIO_CHAIN_BREAK"): soft_err = err
                else: raise
        yield tuple(cp for cp, _, _, _ in snaps), soft_err

def _parse_json_bytes(raw: bytes) -> dict:
    try: state = json.loads(raw, object_pairs_hook=_ledger_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as err: raise DurableIOError("corrupt ledger json", "E_DIO_CHAIN_BREAK") from err
    if type(state) is not dict: raise DurableIOError("invalid ledger", "E_DIO_CHAIN_BREAK")
    return state

def _load_json_ledger(path: Path) -> dict:
    try: return _parse_json_bytes(path.read_bytes())
    except FileNotFoundError: return {}

def _parse_replay_consumed(raw: bytes) -> dict[str, bool]:
    state = _parse_json_bytes(raw); consumed = state.setdefault("consumed", {})
    if len(state) != 1 or type(consumed) is not dict or any(v is not True or not _SHA_RE.fullmatch(k) for k, v in consumed.items()):
        raise DurableIOError("corrupt approval ledger", "E_DIO_CHAIN_BREAK")
    return consumed

class ApprovalReplayGate:
    def __init__(self, path: Path, *, latch: TaintLatch | None = None):
        self._path, self._latch = Path(path), latch or TaintLatch()
        self._lock_holder = _path_lock_for_key(_canon_snapshot(self._path)[1]); self._lock = self._lock_holder.lock
        self._cache_lock, self._cache = threading.Lock(), None

    def _clear_cache(self, path_key: str) -> None:
        with self._cache_lock:
            if self._cache is not None and self._cache[0] == path_key: self._cache = None

    def _current_consumed(self, path: Path, path_key: str) -> dict[str, bool]:
        try: raw = path.read_bytes()
        except FileNotFoundError: self._clear_cache(path_key); return {}
        digest = hashlib.sha256(raw).digest()
        with self._cache_lock:
            if self._cache is not None and self._cache[:2] == (path_key, digest): return dict(self._cache[2])
        consumed = _parse_replay_consumed(raw)
        with self._cache_lock: self._cache = (path_key, digest, consumed)
        return dict(consumed)

    def _consume_locked(self, key: str, path: Path, *, before_commit=None, _prepare=None):
        path_key = os.path.normcase(os.fspath(path))
        consumed = self._current_consumed(path, path_key)
        _check(key not in consumed, _REPLAY)
        commit_after = _prepare() if _prepare is not None else None
        result = before_commit() if before_commit is not None else None
        updated = {**consumed, key: True}; payload = {"consumed": updated}
        try: publish_ledger(path, payload, self._latch, sync=fsync_or_taint, replace=replace_atomic)
        except BaseException: self._clear_cache(path_key); raise
        raw = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("ascii")
        with self._cache_lock: self._cache = (path_key, hashlib.sha256(raw).digest(), updated)
        return commit_after() if commit_after is not None else result

    def consume(self, card_digest, principal_id, nonce, *, before_commit=None, after_commit=None):
        """Reject duplicates before HEM-05, publish replay ledger first, then invoke after_commit."""
        key = _digest([card_digest, principal_id, nonce])
        with _lock_ledgers((self._path, self._latch, False)) as ((path,), _):
            result = self._consume_locked(key, path, before_commit=before_commit)
        return after_commit() if after_commit is not None else result


def verify_approval(approval_bytes: bytes, card: EffectCard, *, governor: FatigueGovernor | None = None,
                    trusted_approvers: Mapping[str, tuple[str, str]] | None = None,
                    replay_ledger: Path | ApprovalReplayGate | None = None,
                    now_ms: int | None = None, param_table_scrolled_end: bool = False,
                    typed_digest_suffix: str = "", principal_registry=None) -> EffectApproval:
    if (not isinstance(card, EffectCard) or type(card.canonical) is not bytes or type(card._verified) is not bytes
            or not hmac.compare_digest(card._verified, hmac.digest(_CARD_TAG_KEY, card.canonical, "sha256"))):
        raise EffectCardError(_BAD_SIG, "unverified card")
    d = parse_strict_jcs(approval_bytes)
    _closed(d, "schema card_digest decision approver nonce issued_at_ms ttl_ms "
               "dwell_ms reread_passed hem05_state sig_b64u")
    _check(d["schema"] == APPROVAL_SCHEMA and d["decision"] in ("approve", "deny"))
    _match("[0-9a-f]{32}", d["nonce"])
    _check(type(d["issued_at_ms"]) is int and 0 < d["issued_at_ms"] <= MAX_INT)
    _check(type(d["ttl_ms"]) is int and 0 < d["ttl_ms"] <= 86_400_000)
    _check(type(d["dwell_ms"]) is int and d["dwell_ms"] >= 0 and type(d["reread_passed"]) is bool)
    _check(d["hem05_state"] in _STATES)
    who = d["approver"]
    if principal_registry is not None and type(who) is dict:
        rec = principal_registry.get_human(who.get("principal_id"))
        _check(rec is not None and (rec.key_alg, rec.pubkey_b64u) == (who.get("key_alg"), who.get("pubkey_b64u")),
               "E_CARD_AGENT_APPROVER")
    _principal(who, "human")
    _match(_SHA, d["card_digest"])
    _check(who["pubkey_b64u"] != card.proposer["pubkey_b64u"], "E_CARD_AGENT_APPROVER")
    pin = _pinned(who, trusted_approvers, "E_CARD_UNKNOWN_APPROVER")
    _check(d["card_digest"] == card.card_digest == _digest(_unsigned(json.loads(card.canonical))),
           "E_CARD_HASH_MISMATCH")
    signature = d.pop("sig_b64u")
    _match("[A-Za-z0-9_-]{86,4500}", signature)
    _verify(pin, signature, APPROVAL_SIGN_PREFIX + jcs_bytes(d))
    now = _now(now_ms)
    _check(type(now) is int and d["issued_at_ms"] <= now <= d["issued_at_ms"] + d["ttl_ms"], "E_CARD_EXPIRED")
    if d["decision"] == "approve": _check(check_narration_alignment(card), "E_CARD_NARRATION_MISMATCH")
    gate = ApprovalReplayGate(replay_ledger) if isinstance(replay_ledger, Path) else replay_ledger
    if not isinstance(gate, ApprovalReplayGate): raise EffectCardError(_REPLAY, "replay ledger required")
    if governor is None:
        def check_no_gov():
            if d["decision"] == "approve":
                _check(d["hem05_state"] != "COOLDOWN", "E_HEM05_COOLDOWN")
                if d["hem05_state"] == "REREAD":
                    _check(d["reread_passed"] and param_table_scrolled_end is True
                           and _matches_suffix(card.effect["params_digest"], typed_digest_suffix), "E_HEM05_REREAD_REQUIRED")
            return d["hem05_state"]
        state = gate.consume(card.card_digest, who["principal_id"], d["nonce"], before_commit=check_no_gov)
    elif (isinstance(governor, FatigueGovernor) and type(governor).submit_decision is FatigueGovernor.submit_decision
          and "submit_decision" not in governor.__dict__):
        key = _digest([card.card_digest, who["principal_id"], d["nonce"]])
        with _lock_ledgers((gate._path, gate._latch, False), (governor._path, governor._latch, d["decision"] == "deny")) as ((gate_p, gov_p), gov_err):
            prepare = lambda: governor._prepare_locked(
                who["principal_id"], card, d["decision"], now_ms=now, reread_passed=d["reread_passed"],
                typed_digest_suffix=typed_digest_suffix, param_table_scrolled_end=param_table_scrolled_end, lock_err=gov_err, path=gov_p,
            )
            state = gate._consume_locked(key, gate_p, _prepare=prepare)
    else:
        if isinstance(governor, FatigueGovernor) and _canon_snapshot(gate._path)[1] == _canon_snapshot(governor._path)[1]:
            raise EffectCardError(_REPLAY, "separate replay ledger required")
        commit_custom = lambda: governor.submit_decision(
            who["principal_id"], card, d["decision"], now_ms=now, reread_passed=d["reread_passed"],
            typed_digest_suffix=typed_digest_suffix, param_table_scrolled_end=param_table_scrolled_end,
        )
        state = gate.consume(card.card_digest, who["principal_id"], d["nonce"], after_commit=commit_custom)
    return EffectApproval(card.card_digest, d["decision"], who["principal_id"], d["dwell_ms"],
                          d["reread_passed"], state, jcs_bytes(dict(d, sig_b64u=signature)))


def _now(ms): return time.time_ns() // 1_000_000 if ms is None else ms

def _state(row, now):
    if (type(row) is not dict or type(row.get("fast", [])) is not list
            or any(type(t) is not int for t in row.get("fast", []))
            or row.get("until") is not None and type(row["until"]) is not int):
        raise DurableIOError("corrupt fatigue ledger", "E_DIO_CHAIN_BREAK")
    return "READY" if row.get("until") is None else ("COOLDOWN" if now < row["until"] else "REREAD")

def _remember_visible(visible, key, value, *, approved=None):
    visible[key] = value; visible.move_to_end(key)
    if len(visible) > _HEM05_MAX_ROWS:
        if approved:
            victim, _ = approved.popitem(last=False)
            del visible[victim]
        else: visible.popitem(last=False)

def _matches_suffix(params_digest, typed_digest_suffix):
    return (type(typed_digest_suffix) is str and len(params_digest) >= 6 and len(typed_digest_suffix) == 6
            and typed_digest_suffix.isascii() and params_digest[-6:].isascii()
            and hmac.compare_digest(typed_digest_suffix, params_digest[-6:]))

class FatigueGovernor:
    """Wall-clock deadlines survive restarts. A missing visibility event always counts as fast."""

    def __init__(self, path: Path, *, latch: TaintLatch | None = None):
        self._path, self._latch = Path(path), latch or TaintLatch()
        self._lock_holder = _path_lock_for_key(_canon_snapshot(self._path)[1]); self._lock = self._lock_holder.lock
        self._visible = OrderedDict()

    def record_visible(self, principal_id: str, card_digest: str, *, now_ms: int | None = None) -> int:
        holder = _path_lock_for_key(_canon_snapshot(self._path)[1])
        with holder.lock:
            now = _now(now_ms); _remember_visible(self._visible, (principal_id, card_digest), now); return now

    def state_of(self, principal_id: str, *, now_ms: int | None = None) -> str:
        with _lock_ledgers((self._path, self._latch, False)) as ((path,), _):
            return _state(_load_json_ledger(path).get(principal_id, {}), _now(now_ms))

    def _prepare_locked(self, principal_id: str, card: EffectCard, decision: str, *,
                        now_ms: int | None = None, param_table_scrolled_end: bool = False,
                        typed_digest_suffix: str = "", reread_passed: bool = True, lock_err=None, path: Path):
        _check(decision in ("approve", "deny")); now = _now(now_ms)
        if decision == "deny":
            # A denial never advances the window. Surface corrupt state separately.
            if lock_err is not None: return lambda: "COOLDOWN"
            try: state = _state(_load_json_ledger(path).get(principal_id, {}), now)
            except OSError as err:
                if isinstance(err, DurableIOError) and err.code == "E_DIO_CHAIN_BREAK": raise
                state = "COOLDOWN"
            return lambda: state
        ledger = _load_json_ledger(path)
        row = ledger.setdefault(principal_id, {}); state = _state(row, now)
        _check(state != "COOLDOWN", "E_HEM05_COOLDOWN"); key = principal_id, card.card_digest
        if state == "REREAD":
            _check(reread_passed is True and param_table_scrolled_end is True and
                   _matches_suffix(card.effect["params_digest"], typed_digest_suffix), "E_HEM05_REREAD_REQUIRED")
            row.clear()
        else:
            fast = [t for t in (min(t, now) for t in row.get("fast", [])) if now - t <= HEM05_WINDOW_S * 1000]
            if now - self._visible.get(key, now) < HEM05_FAST_MS: fast.append(now)
            row["fast"] = fast
            if len(fast) >= HEM05_TRIGGER: row["until"] = now + HEM05_COOLDOWN_S * 1000
        def commit() -> str:
            publish_ledger(path, ledger, self._latch, sync=fsync_or_taint, replace=replace_atomic)
            self._visible.pop(key, None); return _state(row, now)
        return commit

    def submit_decision(self, principal_id: str, card: EffectCard, decision: str, *,
                        now_ms: int | None = None, param_table_scrolled_end: bool = False,
                        typed_digest_suffix: str = "", reread_passed: bool = True) -> str:
        with _lock_ledgers((self._path, self._latch, decision == "deny")) as ((path,), lock_err):
            return self._prepare_locked(
                principal_id, card, decision, now_ms=now_ms, param_table_scrolled_end=param_table_scrolled_end,
                typed_digest_suffix=typed_digest_suffix, reread_passed=reread_passed, lock_err=lock_err, path=path,
            )()


GAIN_COST_KINDS = frozenset({"files_touched", "tests_delta", "contract_clauses_satisfied",
                             "contract_clauses_violated", "blast_radius_paths", "reverts_option_ids"})
BANNED_AFFORDANCE_KEYS = frozenset({"whatif", "heatmap", "logprob", "logprobs"})
_BANNED_TERMS = ("whatif", "heatmap", "logprobs", "logprob")
_BANNED_TOKEN_PAIRS = (("what", "if"), ("heat", "map"), ("log", "probs"), ("log", "prob"))
_ALPHA_CHUNK_RE = re.compile(r"[A-Za-z]+")
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z])(?=[A-Z])")
_CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0455\u04bb\u043d\u043c\u0442"
    "\u0410\u0415\u041e\u0420\u0421\u0423\u0425\u0406\u0405\u04ba\u041d\u041c\u0422"
    "\u0391\u0395\u0397\u0399\u039c\u039f\u03a1\u03a4\u0251\u03b1\u03bf\u03c1\u03b9\u0131",
    "aeopcyxishhmtAEOPCYXISHHMTAEHIMOPTaaopii",
)
_CYRILLIC_CONFUSABLES = {k: v for k, v in _CONFUSABLES.items() if 0x400 <= k < 0x500}
_ROOT_CTX_MAP = {
    "effect": "effect", "target": "target", "plan_assumptions": "assumptions", "options": "options",
    "params": "data", "params_rows": "data", "path": "data", "paths": "data", "file_path": "data", "file_paths": "data",
}
_ELEM_CTX_MAP = {"assumptions": "assumption", "options": "option", "gain_cost": "gain_cost_item", "data": "data"}
NARRATION_LABEL = "agent narration (unverified)"


def _boundary_start(s: str, pos: int) -> bool:
    return (pos == 0 or (s[pos - 1].islower() and s[pos].isupper())
            or (s[pos].isupper() and pos + 1 < len(s) and s[pos + 1].islower()))


def _term_in_chunk(chunk: str, low: str, term: str) -> bool:
    n, m, all_low, pos = len(chunk), len(term), chunk.islower(), low.find(term)
    while pos != -1:
        if (all_low or _boundary_start(chunk, pos)) and (all_low or pos + m == n or chunk[pos + m].isupper()):
            return True
        pos = low.find(term, pos + 1)
    return False


def _has_banned_affordance_text(text: str) -> bool:
    if text.isascii(): variants = (text,)
    else:
        v1 = "".join(ch for ch in unicodedata.normalize("NFKD", text) if unicodedata.category(ch) not in ("Cf", "Mn")).translate(_CONFUSABLES)
        v2 = "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf").translate(_CYRILLIC_CONFUSABLES)
        variants = (v1,) if v1 == v2 else (v1, v2)
    for cleaned in variants:
        chunks = _ALPHA_CHUNK_RE.findall(cleaned)
        lows = [c.lower() for c in chunks]
        if (any(t in tok.lower() for c in chunks for tok in _CAMEL_SPLIT_RE.split(c) for t in _BANNED_TERMS)
                or any(_term_in_chunk(c, lo, t) for c, lo in zip(chunks, lows) for t in _BANNED_TERMS)):
            return True
        for i in range(len(chunks) - 1):
            left, right, ll, rl = chunks[i], chunks[i + 1], lows[i], lows[i + 1]
            if any(ll.endswith(lw) and rl.startswith(rw) and _boundary_start(left, len(left) - len(lw))
                   and (len(rw) == len(right) or right[len(rw)].isupper()) for lw, rw in _BANNED_TOKEN_PAIRS):
                return True
    return False


def assert_no_banned_affordances(payload, *, on_plane_b=None, options=False) -> None:
    if isinstance(payload, Mapping): root_ctx = "root"
    elif options and isinstance(payload, Collection) and not isinstance(payload, (str, bytes, bytearray)): root_ctx = "options"
    else: root_ctx = "strict"
    pending, seen = [(payload, root_ctx)], set()
    while pending:
        node, ctx = pending.pop()
        if isinstance(node, str):
            if ctx != "data" and _has_banned_affordance_text(node): _check(False, "E_CARD_BANNED_AFFORDANCE", on_plane_b, "card field")
        elif isinstance(node, Mapping):
            if (marker := (id(node), ctx)) in seen: continue
            seen.add(marker)
            blast_value = ctx == "gain_cost_item" and node.get("kind") == "blast_radius_paths"
            for k, v in node.items():
                if options and re.search("narration|prose", str(k), re.I): _check(False, "E_EFFECT_CARD_NARRATION_FORGED", on_plane_b, "option narration")
                if isinstance(k, str):
                    if _has_banned_affordance_text(k): _check(False, "E_CARD_BANNED_AFFORDANCE", on_plane_b, "card field")
                    k_low = k.casefold()
                else: pending.append((k, "strict")); k_low = ""
                if ctx == "data": child_ctx = "data"
                elif ctx == "root": child_ctx = _ROOT_CTX_MAP.get(k_low, "strict")
                elif ctx == "effect": child_ctx = "strict" if k_low in ("effect", "options") else _ROOT_CTX_MAP.get(k_low, "strict")
                elif (ctx == "target" and k_low == "ref") or (ctx == "assumption" and k_low == "subject") or (blast_value and k_low == "value"): child_ctx = "data"
                elif ctx == "option" and k_low in ("gain", "cost"): child_ctx = "gain_cost"
                else: child_ctx = "strict"
                pending.append((v, child_ctx))
        elif isinstance(node, Collection) and not isinstance(node, (str, bytes, bytearray)):
            if (marker := (id(node), ctx)) in seen: continue
            seen.add(marker); elem_ctx = _ELEM_CTX_MAP.get(ctx, "strict")
            pending.extend((item, elem_ctx) for item in node)


def validate_gain_cost_options(options, *, on_plane_b=None) -> list[dict]:
    assert_no_banned_affordances(options, on_plane_b=on_plane_b, options=True)
    require = lambda ok: _check(ok, "E_CARD_UNSOURCED_FIELD", on_plane_b, "gain or cost")
    require(type(options) is list and 2 <= len(options) <= 4)
    for option in options:
        require(type(option) is dict and option.keys() == {"option_id", "gain", "cost", "params_digest"})
        require(all(type(option[k]) is str and option[k].strip() for k in ("option_id", "params_digest")))
        require(type(option.get("gain")) is list and type(option.get("cost")) is list)
        for item in option["gain"] + option["cost"]:
            require(type(item) is dict and item.keys() == {"kind", "value", "source_event_id"}
                    and type(item["kind"]) is str and item["kind"] in GAIN_COST_KINDS
                    and type(item["source_event_id"]) is str and item["source_event_id"].strip())
    return options


def narration_forged(*models) -> bool:
    """Apply the strictest gate declaration to every card and story wrapper."""
    restricted = any(map(_restricted, models))
    flags = ("substituted", "replaces_card", "replaces_options", "conflict")
    for model in models:
        if (model.get("card_digest_mismatch") or any(model.get("narration_" + f) for f in flags)
                or model.get("narration_wrapped") is False or restricted and model.get("narration_redacted") is False):
            return True
        for name in model.keys() & {"narration", "prose", "prose_state"}:
            note = model[name]
            if type(note) is not dict or any(map(note.get, flags)) or note.get("wrapped") is False:
                return True
            policy, count = note.get("policy"), note.get("line_count")
            if restricted or policy == "redacted" or note.get("redacted") is True:
                if (policy != "redacted" and not (restricted and policy == "collapsed")
                        or note.get("redacted") is False or "text" in note or note.get("lines", []) != []
                        or restricted and count is not None and (type(count) is not int or count != 0)):
                    return True
            elif (note.get("label") != NARRATION_LABEL
                  or note.get("collapsed", note.get("default_collapsed")) is not True):
                return True
    return False


def validate_card_narration(payload, *, on_plane_b=None) -> None:
    assert_no_banned_affordances(payload, on_plane_b=on_plane_b)
    require = lambda ok: _check(ok, "E_EFFECT_CARD_NARRATION_FORGED", on_plane_b, "narration")
    require(type(payload) is dict and type(payload.get("gate", {})) is dict)
    effect = payload.get("effect", payload)
    require(payload.get("options") or type(effect) is dict and effect.get("action")
            and effect.get("target") and (type(effect.get("params")) is dict or type(effect.get("params_rows")) is list))
    if "options" in payload: validate_gain_cost_options(payload["options"], on_plane_b=on_plane_b)
    require(not narration_forged(payload))


def effect_card_to_approval_lines(card_model: dict, *, options=None) -> list[dict]:
    model = card_model if options is None else dict(card_model, options=options)
    validate_card_narration(model)
    fields = ("action", "target", "params_rows", "options", "plan_assumptions", "params_digest")
    return [dict(text=f"{key}: {json.dumps(value, sort_keys=True)}", trust="trusted") for key in fields if key in model
            for value in (model[key] if type(model[key]) is list else [model[key]])]


class SupervisoryHem05Gate:
    def __init__(self, *, on_plane_b=None):
        self._lock, self._on_plane_b = threading.RLock(), on_plane_b
        self._rows, self._last_now_ms, self._visible = OrderedDict(), OrderedDict(), OrderedDict()
        # Keep start times for repeat approvals, evicting approved cards before pending ones.
        self._approved_visible = OrderedDict()
        self._idle_keys, self._armed_keys, self._unthrottled_now = OrderedDict(), OrderedDict(), OrderedDict()

    def _is_throttled(self, principal_id: str) -> bool:
        return (row := self._rows.get(principal_id)) is not None and row[1] is not None

    def _record_last_now(self, who: str, now: int) -> None:
        if who in self._last_now_ms:
            self._last_now_ms[who] = now; self._last_now_ms.move_to_end(who)
            if who in self._unthrottled_now: self._unthrottled_now.move_to_end(who)
            return
        if len(self._last_now_ms) >= _HEM05_MAX_ROWS:
            while self._unthrottled_now:
                victim, _ = self._unthrottled_now.popitem(last=False)
                if not self._is_throttled(victim) and self._last_now_ms.pop(victim, None) is not None: break
            if len(self._last_now_ms) >= _HEM05_MAX_ROWS: return
        self._last_now_ms[who] = now; self._last_now_ms.move_to_end(who)
        if not self._is_throttled(who): self._unthrottled_now[who] = None; self._unthrottled_now.move_to_end(who)

    def _evict_non_throttled_row(self) -> bool:
        for bucket in (self._idle_keys, self._armed_keys):
            while bucket:
                victim, _ = bucket.popitem(last=False)
                if not self._is_throttled(victim) and self._rows.pop(victim, None) is not None: return True
        return False

    def _store_row(self, principal_id: str, fast: list[int], until: int | None) -> None:
        if principal_id not in self._rows and len(self._rows) >= _HEM05_MAX_ROWS:
            _check(self._evict_non_throttled_row(), "E_HEM05_SURGE_COOLDOWN")
        self._rows[principal_id] = (fast, until); self._rows.move_to_end(principal_id)
        self._idle_keys.pop(principal_id, None); self._armed_keys.pop(principal_id, None)
        if until is not None: self._unthrottled_now.pop(principal_id, None)
        else:
            bucket = self._armed_keys if fast else self._idle_keys
            bucket[principal_id] = None; bucket.move_to_end(principal_id)
            if principal_id in self._last_now_ms:
                self._unthrottled_now[principal_id] = None; self._unthrottled_now.move_to_end(principal_id)

    @contextmanager
    def _sample(self, who, card, digest, now_ms, deny=False):
        try:
            _check(type(who) is str and re.fullmatch(r"human:[a-z0-9][a-z0-9._-]{0,63}", who), "E_CARD_AGENT_APPROVER")
            _check(deny or all(type(s) is str and s.strip() for s in (digest, card)), "E_CARD_DIGEST_MISMATCH")
            with self._lock:
                now = _now(now_ms)
                _check(type(now) is int and (deny or now >= self._last_now_ms.get(who, 0)), "E_HEM05_REREAD_REQUIRED")
                yield (who, card), now
                if not deny: self._record_last_now(who, now)
        except EffectCardError as exc:
            if self._on_plane_b is not None: self._on_plane_b(dict(code=exc.code, detail="supervisory approval"))
            raise

    def record_visible(self, principal_id, params_digest, *, card_digest="", now_ms=None):
        with self._sample(principal_id, card_digest, params_digest, now_ms) as (key, now):
            self._approved_visible.pop(key, None)
            _remember_visible(self._visible, key, (params_digest, now), approved=self._approved_visible)

    def decide(self, principal_id: str, params_digest: str, decision: str, *, dwell_ms: int, now_ms: int,
               reread_scrolled: bool = False, typed_digest_suffix: str = "", reread_suffix: str | None = None,
               card_digest: str = "") -> dict:
        deny = decision == "deny"
        with self._sample(principal_id, card_digest, params_digest, now_ms, deny) as (key, now):
            fast, until = self._rows.get(principal_id, ([], None))
            state = "ARMED" if until is None else "COOLDOWN" if now < until else "REREAD"
            if deny: return dict(decision=decision, state=state, throttled=False)
            _check(decision == "approve" and key in self._visible, "E_HEM05_REREAD_REQUIRED")
            digest, start = self._visible[key]
            _check(digest == params_digest, "E_CARD_DIGEST_MISMATCH")
            _check(state != "COOLDOWN", "E_HEM05_SURGE_COOLDOWN")
            _check(now >= start and type(dwell_ms) is int and dwell_ms >= 0, "E_HEM05_REREAD_REQUIRED")
            if reread_suffix is not None:
                _check(type(reread_suffix) is type(typed_digest_suffix) is str
                       and (not typed_digest_suffix or not reread_suffix or typed_digest_suffix == reread_suffix),
                       "E_CARD_DIGEST_MISMATCH")
                typed_digest_suffix = typed_digest_suffix or reread_suffix
            if state == "REREAD":
                _check(reread_scrolled is True and typed_digest_suffix, "E_HEM05_REREAD_REQUIRED")
                _check(_matches_suffix(params_digest, typed_digest_suffix), "E_CARD_DIGEST_MISMATCH")
                fast = []
            else:
                fast = [t for t in fast if now - t <= HEM05_WINDOW_S * 1000]
                if min(dwell_ms, now - start) < HEM05_FAST_MS: fast.append(now)
            until = now + HEM05_COOLDOWN_S * 1000 if len(fast) >= HEM05_TRIGGER else None
            self._store_row(principal_id, fast, until)
            _remember_visible(self._visible, key, (params_digest, now))
            self._approved_visible[key] = None
            self._approved_visible.move_to_end(key)
            return dict(decision=decision, state="ARMED" if until is None else "COOLDOWN", throttled=until is not None)
