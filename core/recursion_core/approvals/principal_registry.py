"""Principal pins and expiring, single-use human sign-offs."""

from __future__ import annotations

import contextlib
import hashlib
import heapq
import json
import os
import re
import stat
import threading
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from recursion_core.approvals.effect_card import (
    APPROVAL_SIGN_PREFIX, EffectCardError, _decode, _encode, _now, parse_strict_jcs,
)
from recursion_core.workspace._durable_io import TaintLatch, _replace_once, fsync_or_taint, locked_ledger, publish_ledger, replace_atomic
_ORIG_REPLACE = replace_atomic
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

E_PRINCIPAL_KEYSTORE_OVERLAP = "E_PRINCIPAL_KEYSTORE_OVERLAP"
E_CARD_AGENT_APPROVER = "E_CARD_AGENT_APPROVER"
AGENT_TRAILER, HUMAN_TRAILER = "Agent-Principal:", "Approved-By:"
_SIGNOFF = b"csl.human-signoff.v1\x00"
_TTL, _CAP = 300_000, 16_384
_TOKEN = re.compile(r"[!-~]{1,256}")  # a digest, a key id or a group: nothing a reader cannot see, and bounded
_PRINCIPAL = re.compile(r"(agent|human):[a-z0-9][a-z0-9._-]{0,63}")
# Raw key bytes per algorithm, and the signature bytes of the two fixed-size ones (P-256 signs in DER).
_KEY_BYTES = {"ed25519": (32,), "ml-dsa-65": (1952,), "p256": (33, 65)}
_SIG_BYTES = {"ed25519": 64, "ml-dsa-65": 3309}
_ASSERTION = {"authenticatorData", "clientDataJSON"}
_TX_DEFERRED = threading.local()


def defer_post_consume(callback, *, on_failure: bool = True) -> bool:
    queue = getattr(_TX_DEFERRED, "queue", None)
    if queue is None: return False
    queue.append((callback, bool(on_failure)))
    return True


class PrincipalRegistryError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(code + (": " + detail if detail else ""))


@dataclass(frozen=True)
class PrincipalRecord:
    principal_id: str; principal_kind: str; key_alg: str; pubkey_b64u: str; key_id: str
    hardware_backed: bool = False; multisig_group: str | None = None
    rp_id: str | None = None; expected_site: str | None = None  # the WebAuthn binding, whole or absent


def _token(value) -> bool:
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _kind(principal_id):
    match = type(principal_id) is str and _PRINCIPAL.fullmatch(principal_id)
    return match.group(1) if match else None


def _raw_key(key_alg: str, pubkey_b64u) -> bytes:
    """The key's raw bytes. A P-256 point comes back compressed, so its two encodings are one key."""
    if type(pubkey_b64u) is not str or len(pubkey_b64u) > 2603: raise ValueError
    raw = _decode(pubkey_b64u)
    if len(raw) not in _KEY_BYTES[key_alg]: raise ValueError
    if key_alg == "p256":
        if raw[0] not in ((2, 3) if len(raw) == 33 else (4,)): raise ValueError
        if len(raw) == 65: raw = bytes([2 + (raw[64] & 1)]) + raw[1:33]
    return raw


def _webauthn_signed(rec: PrincipalRecord, assertion, message: bytes, floor: int | None) -> tuple[bytes, int]:
    """The bytes an authenticator signed for this message, and its counter, or ValueError."""
    if rec.rp_id is None or not isinstance(assertion, Mapping) or set(assertion) != _ASSERTION: raise ValueError
    encoded = assertion["authenticatorData"], assertion["clientDataJSON"]
    if any(type(text) is not str or len(text) > 4096 for text in encoded): raise ValueError
    auth, client_raw = map(_decode, encoded)
    client = parse_strict_jcs(client_raw)
    if (len(auth) < 37 or auth[:32] != hashlib.sha256(rec.rp_id.encode()).digest() or auth[32] & 0x05 != 0x05
            or client.get("type") != "webauthn.get" or client.get("origin") != rec.expected_site
            or client.get("crossOrigin", False) is not False
            or client.get("challenge") != _encode(hashlib.sha256(message).digest())):
        raise ValueError
    count = int.from_bytes(auth[33:37], "big")
    if floor and count <= floor: raise ValueError  # a cloned or rolled back authenticator
    return auth + hashlib.sha256(client_raw).digest(), count


class _CallbackAbort(Exception):
    def __init__(self, exc: BaseException):
        self.exc = exc


class PrincipalRegistry:
    """Private keys stay with the caller. Registration never silently replaces a pin."""

    def __init__(self, *, on_plane_b=None, replay_path: Path | None = None):
        self._lock, self._consume_lock = threading.Lock(), threading.Lock()
        self.on_plane_b, self.plane_b_events = on_plane_b, []
        self._agent_keys, self._human_keys, self._key_ids, self._pubkeys = {}, {}, {}, {}
        self._consumed_signoffs, self._watermark = OrderedDict(), 0
        self._expiry_heap: list[tuple[int, str]] = []
        self._path, self._latch = replay_path, TaintLatch()
        self._consumer = None  # the thread inside _consume_lock, which is not re-entrant

    def _emit_plane_b(self, code, detail, **extra):
        event = dict(code=code, detail=detail, **extra)
        with self._lock:
            self.plane_b_events.append(event)
            del self.plane_b_events[:-512]
        sink, copied = self.on_plane_b, event.copy()
        # Inside a consumption the sink is told once its locks are released: one that asked for a sign-off would hang.
        if sink is not None and not defer_post_consume(lambda: sink(copied)):
            sink(copied)

    def refuse(self, code, detail):
        self._emit_plane_b(code, detail)
        raise PrincipalRegistryError(code, detail)

    def generate_keypair(self, principal_id: str, *, hardware_backed: bool = False,
                         multisig_group: str | None = None) -> tuple[PrincipalRecord, bytes]:
        kind = _kind(principal_id)
        if kind is None:
            self.refuse(E_PRINCIPAL_KEYSTORE_OVERLAP, "invalid principal")
        try:
            private_type, _ = signing.signing_backend()
            private_key = private_type.generate()
            pubkey = _encode(private_key.public_key().public_bytes_raw())
            secret = private_key.private_bytes_raw()
        except (Refused, TypeError, ValueError, AttributeError):
            self.refuse(E_PRINCIPAL_KEYSTORE_OVERLAP, "key generation failed")
        return self._register(kind, principal_id, pubkey, "ed25519", None, hardware_backed, multisig_group), secret

    def register_agent(self, principal_id: str, pubkey_b64u: str, *, key_alg: str = "ed25519", key_id_override: str | None = None) -> PrincipalRecord:
        return self._register("agent", principal_id, pubkey_b64u, key_alg, key_id_override)

    def register_human(self, principal_id: str, pubkey_b64u: str, *, key_alg: str = "ed25519", hardware_backed: bool = False,
                       multisig_group: str | None = None, key_id_override: str | None = None,
                       rp_id: str | None = None, expected_site: str | None = None) -> PrincipalRecord:
        return self._register("human", principal_id, pubkey_b64u, key_alg, key_id_override, hardware_backed, multisig_group,
                              rp_id, expected_site)

    def _register(self, kind, principal_id, pubkey_b64u, key_alg, override,
                  hardware_backed=False, multisig_group=None, rp_id=None, expected_site=None):
        if (_kind(principal_id) != kind or type(key_alg) is not str or key_alg not in _KEY_BYTES or type(hardware_backed) is not bool
                or multisig_group is not None and not _token(multisig_group)
                or (rp_id, expected_site) != (None, None) and not (_token(rp_id) and _token(expected_site))
                or override is not None and not _token(override)):
            self.refuse(E_PRINCIPAL_KEYSTORE_OVERLAP, "invalid principal or key metadata")
        try:
            raw = _raw_key(key_alg, pubkey_b64u)
            own = (signing.key_id(raw.hex()) if key_alg == "ed25519"
                   else f"{key_alg}:{hashlib.sha256(raw).hexdigest()[:32]}")
            kid = own if override is None else override
        except (ValueError, EffectCardError, Refused):
            self.refuse(E_PRINCIPAL_KEYSTORE_OVERLAP, "invalid public key")
        record = PrincipalRecord(principal_id, kind, key_alg, pubkey_b64u, kid, hardware_backed, multisig_group, rp_id, expected_site)
        point = _encode(raw)
        store = self._agent_keys if kind == "agent" else self._human_keys
        with self._lock:
            # Index the bytes separately so an overridden key id cannot hide a shared key, and the key's own id
            # beside an override, so no other principal can be pinned under it.
            if (self._key_ids.get(kid, principal_id) == principal_id
                    and self._key_ids.get(own, principal_id) == principal_id
                    and (principal_id in store or len(store) < _CAP)
                    and self._pubkeys.get(point, principal_id) == principal_id
                    and store.get(principal_id, record) == record):
                store[principal_id] = record
                self._key_ids[kid] = self._key_ids[own] = self._pubkeys[point] = principal_id
                return record
        self.refuse(E_PRINCIPAL_KEYSTORE_OVERLAP, "key or principal already pinned")

    def get_agent(self, principal_id) -> PrincipalRecord | None:
        with self._lock: return self._agent_keys.get(principal_id) if _kind(principal_id) == "agent" else None

    def get_human(self, principal_id) -> PrincipalRecord | None:
        with self._lock: return self._human_keys.get(principal_id) if _kind(principal_id) == "human" else None

    def trusted_proposers(self) -> dict[str, tuple[str, str]]:
        with self._lock: return {pid: (rec.key_alg, rec.pubkey_b64u) for pid, rec in self._agent_keys.items()}

    def trusted_approvers(self) -> dict[str, tuple[str, str]]:
        with self._lock: return {pid: (rec.key_alg, rec.pubkey_b64u) for pid, rec in self._human_keys.items()}

    def format_trailer(self, principal_id: str) -> str:
        kind = _kind(principal_id)
        if kind is None: self.refuse(E_CARD_AGENT_APPROVER, "invalid trailer principal")
        return f"{AGENT_TRAILER if kind == 'agent' else HUMAN_TRAILER} {principal_id}"

    def verify_approval_trailer(self, trailer: str) -> str:
        if type(trailer) is str and trailer.startswith(HUMAN_TRAILER):
            principal_id = trailer[len(HUMAN_TRAILER):].lstrip(" \t")
            if self.get_human(principal_id) is not None: return principal_id
        self.refuse(E_CARD_AGENT_APPROVER, "registered human approval trailer required")

    def sign_bytes(self, private_key_or_bytes, message: bytes) -> str:
        try:
            key = private_key_or_bytes
            if type(message) is not bytes:
                raise TypeError
            if not callable(key):
                private_type, _ = signing.signing_backend()
                if isinstance(key, bytes):
                    key = private_type.from_private_bytes(key)
                if not isinstance(key, private_type):
                    raise TypeError
                key = key.sign
            raw = key(message)
            if type(raw) is not bytes or not raw:
                raise ValueError
            return _encode(raw)
        except Exception:
            self.refuse(E_CARD_AGENT_APPROVER, "signing failed")

    @staticmethod
    def _valid_signature(record, sig_b64u, message, verifier):
        if record is None or type(message) is not bytes or type(sig_b64u) is not str or len(sig_b64u) > 4412:
            return False
        try:
            key, sig, alg = _decode(record.pubkey_b64u), _decode(sig_b64u), record.key_alg
            if not (8 <= len(sig) <= 72 and sig[0] == 0x30 if alg == "p256" else len(sig) == _SIG_BYTES[alg]):
                return False
            if verifier is not None or alg == "ed25519":
                return (signing.verify if verifier is None else verifier)(key.hex(), sig.hex(), message) is True
            check = signing.p256_verifier() if alg == "p256" else signing.mldsa65_verifier()
            return check(key, sig, message) is True
        except Exception:
            return False

    def verify_bytes(self, principal_id: str, sig_b64u: str, message: bytes, *, verifier=None) -> bool:
        record = self.get_agent(principal_id) or self.get_human(principal_id)
        if self._valid_signature(record, sig_b64u, message, verifier):
            return True
        self._emit_plane_b(E_CARD_AGENT_APPROVER, "signature verification failed")
        return False

    @staticmethod
    def signoff_message(principal_id, card_digest, decision, nonce, *, issued_at_ms=None, ttl_ms=_TTL,
                        user_presence_attested=True, params_digest=None) -> bytes:
        body = dict(principal_id=principal_id, card_digest=card_digest, decision=decision, nonce=nonce,
                    issued_at_ms=_now(issued_at_ms), ttl_ms=ttl_ms, user_presence_attested=user_presence_attested)
        if params_digest is not None:
            body["params_digest"] = params_digest
        return _SIGNOFF + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    @staticmethod
    def _merge_disk(entries, watermark, disk, path):
        if disk is not None and (disk or path.exists()):
            if (disk.keys() != {"watermark", "entries"} or type(disk["watermark"]) is not int or disk["watermark"] < 0
                    or disk["watermark"] < watermark
                    or type(disk["entries"]) is not dict or len(disk["entries"]) > _CAP
                    or any(type(k) is not str or type(t) is not int or t < 0 for k, t in disk["entries"].items())):
                return None, None
            merged = OrderedDict(entries)
            for k, t in disk["entries"].items():
                prev = merged.get(k)
                merged[k] = t if prev is None or t > prev else prev
            return merged, disk["watermark"]
        if path and (entries or watermark > 0):
            return None, None
        return (entries.copy() if path else entries), watermark

    @staticmethod
    def _disk_unchanged(path, prior_bytes: bytes | None) -> bool:
        try:
            return (not path.exists()) if prior_bytes is None else (path.read_bytes() == prior_bytes)
        except OSError:
            return False

    def _rollback_disk(self, path, disk, had_disk):
        try:
            if had_disk:
                publish_ledger(path, disk, self._latch, sync=fsync_or_taint, replace=replace_atomic)
            else:
                self._latch.check_writable()
                path.unlink(missing_ok=True)
                if os.name != "nt" and isinstance(path, (str, bytes, os.PathLike)):
                    parent = os.path.dirname(os.fsdecode(path)) or "."
                    if os.path.isdir(parent):
                        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
                        dirfd = os.open(parent, flags)
                        try: fsync_or_taint(dirfd, latch=self._latch)
                        finally: os.close(dirfd)
        except OSError as err:
            self._latch.taint(err)
            raise
        except BaseException as err:
            self._latch.taint(OSError(f"rollback aborted: {type(err).__name__}"))
            raise

    def _has_expired_locked(self, watermark) -> bool:
        heap, store = self._expiry_heap, self._consumed_signoffs
        while heap and store.get(heap[0][1]) != heap[0][0]:
            heapq.heappop(heap)
        if store and not heap:
            heap[:] = [(t, k) for k, t in store.items()]
            heapq.heapify(heap)
        return bool(heap) and heap[0][0] < watermark

    def _prune_memory_locked(self, watermark):
        heap, store = self._expiry_heap, self._consumed_signoffs
        if store and not heap:
            heap[:] = [(t, k) for k, t in store.items()]
            heapq.heapify(heap)
        while heap and heap[0][0] < watermark:
            exp, old_key = heapq.heappop(heap)
            if store.get(old_key) == exp:
                del store[old_key]

    def _consume(self, key, now, expiry, before_commit=None):
        outer = getattr(_TX_DEFERRED, "queue", None)
        deferred = []
        _TX_DEFERRED.queue = deferred
        ok, failed = False, False
        try:
            ok, outcome = self._consume_locked(key, now, expiry, before_commit)
            return ok, outcome
        except BaseException:
            failed = True
            raise
        finally:
            _TX_DEFERRED.queue = outer
            kept = [cb for cb, run_on_fail in deferred if ok or run_on_fail]
            if outer is not None:
                outer.extend((cb, True) for cb in kept)
            else:
                first_exc = None
                for cb in kept:
                    try: cb()
                    except BaseException as exc:
                        if first_exc is None and not failed: first_exc = exc
                if first_exc is not None: raise first_exc

    @contextlib.contextmanager
    def _consuming(self):
        with self._consume_lock:
            self._consumer = threading.get_ident()
            try: yield
            finally: self._consumer = None

    @staticmethod
    def _plain_ledger(path) -> bool:
        """A ledger that is no regular file is refused before it is locked or read: a link would keep its spent
        nonces under another name's lock (or, dangling, none), and a pipe would never be read to its end."""
        try: return stat.S_ISREG(os.lstat(path).st_mode)
        except FileNotFoundError: return True
        except OSError: return False

    def _consume_locked(self, key, now, expiry, before_commit=None):
        # Hold _consume_lock and ledger lock across before_commit while keeping _lock released.
        path = self._path
        if self._consumer == threading.get_ident(): return False, None  # asked by before_commit: the lock never comes
        with self._consuming():
            if path is None:
                with self._lock:
                    watermark = max(now, self._watermark)
                    if (expiry < watermark or key in self._consumed_signoffs
                            or len(self._consumed_signoffs) >= _CAP and not self._has_expired_locked(watermark)):
                        return False, None
                outcome = before_commit() if before_commit is not None else None
                with self._lock:
                    watermark = max(now, self._watermark)
                    if expiry < watermark or key in self._consumed_signoffs: return False, None
                    self._watermark = watermark
                    self._prune_memory_locked(watermark)
                    if len(self._consumed_signoffs) >= _CAP: return False, None
                    self._consumed_signoffs[key] = expiry
                    heapq.heappush(self._expiry_heap, (expiry, key))
                return True, outcome
            if not self._plain_ledger(path): return False, None
            try:
                with locked_ledger(path, self._latch) as disk:
                    with self._lock: base_entries, base_watermark = self._consumed_signoffs.copy(), self._watermark
                    entries, watermark = self._merge_disk(base_entries, base_watermark, disk, path)
                    if entries is None: return False, None
                    watermark = max(now, watermark)
                    if expiry < watermark or key in entries: return False, None
                    entries = OrderedDict((k, t) for k, t in entries.items() if t >= watermark)
                    if len(entries) >= _CAP: return False, None
                    had_disk = bool(disk) or path.exists()
                    try: prior_bytes = path.read_bytes()
                    except FileNotFoundError: prior_bytes = None
                    next_entries = entries.copy()
                    next_entries[key] = expiry
                    replaced = False

                    def _tracked_replace(src, dst, *, latch):
                        nonlocal replaced
                        if replace_atomic is _ORIG_REPLACE:
                            def _once(s, d):
                                nonlocal replaced
                                _replace_once(s, d)
                                replaced = True
                            return replace_atomic(src, dst, latch=latch, replace_fn=_once)
                        res = replace_atomic(src, dst, latch=latch)
                        replaced = True
                        return res

                    try:
                        publish_ledger(path, dict(watermark=watermark, entries=next_entries), self._latch,
                                       sync=fsync_or_taint, replace=_tracked_replace)
                    except BaseException as pub_err:
                        if not replaced and self._disk_unchanged(path, prior_bytes):
                            if isinstance(pub_err, OSError): return False, None
                            raise
                        if self._latch.taint_error is None:
                            try: self._rollback_disk(path, disk, had_disk)
                            except OSError as rb_err:
                                self._emit_plane_b(E_CARD_AGENT_APPROVER, "indeterminate replay ledger persistence")
                                raise PrincipalRegistryError(
                                    E_CARD_AGENT_APPROVER, "indeterminate replay ledger persistence",
                                ) from rb_err
                            if isinstance(pub_err, OSError): return False, None
                            raise
                        self._emit_plane_b(E_CARD_AGENT_APPROVER, "indeterminate replay ledger persistence")
                        raise PrincipalRegistryError(
                            E_CARD_AGENT_APPROVER, "indeterminate replay ledger persistence",
                        ) from pub_err
                    try: outcome = before_commit() if before_commit is not None else None
                    except BaseException as exc:
                        try: self._rollback_disk(path, disk, had_disk)
                        except OSError as rb_err:
                            self._emit_plane_b(E_CARD_AGENT_APPROVER, "replay ledger rollback failed")
                            raise PrincipalRegistryError(
                                E_CARD_AGENT_APPROVER,
                                f"replay ledger rollback failed after {type(exc).__name__}",
                            ) from rb_err
                        raise _CallbackAbort(exc) from None
                    heap = [(t, k) for k, t in next_entries.items()]
                    heapq.heapify(heap)
                    with self._lock: self._consumed_signoffs, self._watermark, self._expiry_heap = next_entries, watermark, heap
                    return True, outcome
            except _CallbackAbort as aborted: raise aborted.exc
            except (ValueError, OSError): return False, None

    def verify_human_signoff(self, *, principal_id, card_digest, decision, sig_b64u=None, nonce=None,
                             user_presence_attested=False, message=None, issued_at_ms=None, ttl_ms=_TTL,
                             params_digest=None, now_ms=None, verifier=None, before_commit=None,
                             webauthn_assertion: Mapping[str, object] | None = None, min_sign_count: int | None = None) -> dict:
        """Verify and spend one human sign-off. A hardware principal pinned with an rp_id must bring a WebAuthn
        assertion over it: authenticatorData and clientDataJSON as unpadded base64url. The result then carries its
        sign_count, the caller's next min_sign_count."""
        rec, now = self.get_human(principal_id), _now(now_ms)
        if (rec is None or user_presence_attested is not True or type(nonce) is not str
                or not re.fullmatch(r"[!-~]{1,128}", nonce) or type(decision) is not str or decision not in ("approve", "deny")
                or not _token(card_digest)
                or min_sign_count is not None and (type(min_sign_count) is not int or min_sign_count < 0)
                or params_digest is not None and not _token(params_digest)):
            self.refuse(E_CARD_AGENT_APPROVER, "invalid sign-off fields")
        try:
            if type(message) is str: message = message.encode()
            if message is not None:
                if type(message) is not bytes or not message.startswith((_SIGNOFF, APPROVAL_SIGN_PREFIX)): raise ValueError
                body = parse_strict_jcs(message.split(b"\x00", 1)[1])
                if issued_at_ms is None: issued_at_ms = body["issued_at_ms"]
            issued = now if issued_at_ms is None else issued_at_ms
            if (type(now) is not int or now < 0 or type(issued) is not int
                    or type(ttl_ms) is not int or not 1 <= ttl_ms <= 3_600_000
                    or not 0 <= issued <= now + 30_000 or now > issued + ttl_ms):
                raise ValueError
            expected = self.signoff_message(principal_id, card_digest, decision, nonce,
                                            issued_at_ms=issued, ttl_ms=ttl_ms, params_digest=params_digest)
            if message is None: message = expected
            elif message != expected:
                if not message.startswith(APPROVAL_SIGN_PREFIX): raise ValueError
                if "params_digest" in body and params_digest is None: raise ValueError
                approver = body.get("approver")
                if type(approver) is not dict or "principal_id" not in approver: raise ValueError
                if "principal_id" in body and body["principal_id"] != approver["principal_id"]: raise ValueError
                body["principal_id"] = approver["principal_id"]
                signed = json.loads(expected[len(_SIGNOFF):])
                if any(type(body[k]) is not type(v) or body[k] != v for k, v in signed.items()): raise ValueError
            key = json.dumps([principal_id, card_digest, nonce])
            with self._lock:
                if key in self._consumed_signoffs: raise ValueError
            sign_count = None
            if webauthn_assertion is not None or rec.hardware_backed and rec.rp_id is not None:
                message, sign_count = _webauthn_signed(rec, webauthn_assertion, message, min_sign_count)
            elif min_sign_count: raise ValueError  # nothing here reports a counter
            if not self._valid_signature(rec, sig_b64u, message, verifier): raise ValueError
        except (ValueError, KeyError, TypeError, EffectCardError, OSError):
            self.refuse(E_CARD_AGENT_APPROVER, "invalid, expired or consumed sign-off")
        ok, outcome = self._consume(key, now, issued + ttl_ms, before_commit=before_commit)
        if not ok: self.refuse(E_CARD_AGENT_APPROVER, "invalid, expired or consumed sign-off")
        res = dict(principal_id=principal_id, card_digest=card_digest, decision=decision,
                   trailer=f"{HUMAN_TRAILER} {principal_id}", hardware_backed=rec.hardware_backed)
        if sign_count is not None: res["sign_count"] = sign_count
        return res if before_commit is None else {**res, "outcome": outcome}
