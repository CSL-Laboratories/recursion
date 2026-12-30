"""Credential admission, single-flight prefix writes and broker-local secrets."""
from __future__ import annotations

import base64, enum, hashlib, json, math, os, sys, threading, time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal, TypeVar

E_QUOTA_POLICY_LOCKED = "E_QUOTA_POLICY_LOCKED"
E_QUOTA_MULTI_CONSUMER = "E_QUOTA_MULTI_CONSUMER"
E_QUOTA_ACCOUNT_ROTATION = "E_QUOTA_ACCOUNT_ROTATION"
E_QUOTA_ROTATION = E_QUOTA_ACCOUNT_ROTATION
E_QUOTA_OAUTH_EXTRACTION = "E_QUOTA_OAUTH_EXTRACTION"
E_QUOTA_PREFIX_FANOUT = "E_QUOTA_PREFIX_FANOUT"
E_FLEET_IDLE_SPEND = "E_FLEET_IDLE_SPEND"
E_QUOTA_BACKPRESSURE = "E_QUOTA_BACKPRESSURE"
E_QUOTA_NO_CREDENTIAL = "E_QUOTA_NO_CREDENTIAL"
T_STREAM_S = GRACE_S = 120
K_MAX, CACHE_TTL_S, _MAX_STICKY, MAX_SECRET_BYTES = 1, 300, 4096, 65536
assert T_STREAM_S + GRACE_S <= CACHE_TTL_S - 60


class PolicyLock(str, enum.Enum):
    PERSONAL_BYO = "PERSONAL_BYO"
    ENTERPRISE_COMMERCIAL = "ENTERPRISE_COMMERCIAL"


class CredKind(str, enum.Enum):
    CONSUMER_CLI = "consumer_cli"
    COMMERCIAL_API = "commercial_api"
    VERTEX_ZDR = "vertex_zdr"
    BEDROCK = "bedrock"


@dataclass
class AimdState:
    cwnd: float = 1.0
    cwnd_max: float = 8.0
    floor: float = 1.0
    retry_after_until: float = 0.0
    inflight: int = 0


class QuotaBrokerError(RuntimeError):
    def __init__(self, error_code: str, detail: str = ""):
        self.code, self.detail = error_code, detail
        super().__init__(error_code, detail)


def _finite_nonnegative(value: object) -> bool:
    # Identity, not membership: a metaclass __eq__ can equal any type. NaN, inf and huge ints fail the range.
    return (type(value) is int or type(value) is float) and 0 <= value <= sys.float_info.max


def forbid_oauth_store_access(path: str | Path):
    stores = (".claude", ".codex", "auth.json", ".credentials", "credentials.json", "oauth", "tokens.json")
    raw, real = str(path), os.path.realpath(str(path))
    if not os.path.isabs(raw) and not raw.startswith(("/", "\\")):
        cwd, norm = os.path.normcase(os.path.realpath(os.getcwd())), os.path.normcase(real)
        if os.path.splitdrive(cwd)[0] == os.path.splitdrive(norm)[0] and os.path.commonpath((cwd, norm)) == cwd:
            real = os.path.relpath(norm, cwd)
    if any(p.strip().startswith(stores) for c in (raw, real) for p in c.casefold().replace("\\", "/").split("/")):
        raise QuotaBrokerError(E_QUOTA_OAUTH_EXTRACTION)


def compute_prefix_key(model: str, system: str, tools: Sequence[dict], cached_blocks: Sequence[dict] = ()) -> str:
    from recursion_core.routes.prompt_cache_plan import partition
    from recursion_core.routes.serving_profile import canonical
    blocks = [("system", system)]
    blocks.extend(("tool", tool) for tool in tools)
    blocks.extend(("history", block) for block in cached_blocks)
    # Reuse the planner's normalized tool table and exact cached record boundaries.
    head, _, history, _ = partition(blocks).tiers
    tools_jcs = canonical(json.loads(head)["tools"])
    h = hashlib.sha256(b"csl.prefix_key.v1\x00")
    for part in (model.encode("utf-8"), system.encode("utf-8"), tools_jcs, history):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.hexdigest()


@dataclass(frozen=True)
class PrefixLeaderTicket:
    prefix_key: str
    generation: int


class PrefixLeaderGate:
    """A ticket elects a writer. A follower returning False may only use the cache."""

    compute_prefix_key = staticmethod(compute_prefix_key)

    def __init__(self, *, clock=time.monotonic):
        self._clock, self._condition, self._next_generation = clock, threading.Condition(), 0
        self._leaders, self.sticky_until, self._idle_sticky = OrderedDict(), {}, OrderedDict()

    def _sync_sticky(self, now: float, key: str | None = None) -> None:
        if key is not None:
            self.sticky_until[key] = until = now + GRACE_S
            if key in self._leaders:
                self._idle_sticky.pop(key, None)
            else:
                self._idle_sticky[key] = until
                self._idle_sticky.move_to_end(key)
        while self._idle_sticky:
            evict = next(iter(self._idle_sticky))
            if self._idle_sticky[evict] > now and len(self.sticky_until) <= _MAX_STICKY:
                break
            self._idle_sticky.popitem(last=False)
            self.sticky_until.pop(evict, None)

    def _expire_leader(self, key: str, now: float) -> bool:
        leader = self._leaders.get(key)
        if leader is None or now - leader[1] < T_STREAM_S:
            return False
        leader[0].set()
        del self._leaders[key]
        if (until := self.sticky_until.get(key)) is not None:
            if until <= now:
                del self.sticky_until[key]
            else:
                self._idle_sticky[key] = until
        return True

    def _prune_expired_leaders(self, now: float, key: str | None = None) -> None:
        woke = key in self._leaders and self._expire_leader(key, now)
        while self._leaders and now - self._leaders[head := next(iter(self._leaders))][1] >= T_STREAM_S:
            woke = self._expire_leader(head, now) or woke
        if woke:
            self._condition.notify_all()

    def begin_prefix_write(self, prefix_key: str, *, allow_wait: bool = False, timeout_s: float = T_STREAM_S,
                           requested_k: int = 1) -> PrefixLeaderTicket | Literal[False]:
        # A str subclass can hash apart from its equal and elect a second writer.
        if type(prefix_key) is not str or type(requested_k) is not int or requested_k != K_MAX:
            raise QuotaBrokerError(E_QUOTA_PREFIX_FANOUT)
        with self._condition:
            now = self._clock()
            self._prune_expired_leaders(now, prefix_key)
            leader = self._leaders.get(prefix_key)
            if leader is None:
                self._next_generation += 1
                self._leaders[prefix_key] = threading.Event(), now, self._next_generation
                self._sync_sticky(now, prefix_key)
                return PrefixLeaderTicket(prefix_key, self._next_generation)
            if not allow_wait:
                raise QuotaBrokerError(E_QUOTA_PREFIX_FANOUT)
            # A subsequent writer has its own signal. It cannot strand this follower.
            event, started, _ = leader
            remaining = T_STREAM_S - (now - started)
            if not self._condition.wait_for(event.is_set, timeout=max(0.0, min(timeout_s, remaining))):
                self._prune_expired_leaders(self._clock(), prefix_key)
                if not event.is_set():
                    raise QuotaBrokerError(E_QUOTA_BACKPRESSURE, "prefix leader timed out")
            self._sync_sticky(self._clock(), prefix_key)
            return False

    @staticmethod
    def _resolve_ticket(prefix_key_or_ticket: str | PrefixLeaderTicket, generation: int | None) -> tuple[str, int]:
        if isinstance(prefix_key_or_ticket, PrefixLeaderTicket):
            if generation is not None and generation != prefix_key_or_ticket.generation:
                raise ValueError("generation mismatch")
            return prefix_key_or_ticket.prefix_key, prefix_key_or_ticket.generation
        if type(generation) is not int or generation <= 0:
            raise QuotaBrokerError(E_QUOTA_PREFIX_FANOUT, "leader generation required")
        return prefix_key_or_ticket, generation

    def _signal_leader(self, prefix_key_or_ticket, generation, *, finish: bool) -> bool:
        key, gen = self._resolve_ticket(prefix_key_or_ticket, generation)
        with self._condition:
            leader = self._leaders.get(key)
            if leader is None or leader[2] != gen:
                return False
            leader[0].set()
            if finish:
                del self._leaders[key]
            self._sync_sticky(self._clock(), key)
            self._condition.notify_all()
            return True

    def mark_cache_written(self, prefix_key_or_ticket: str | PrefixLeaderTicket, *,
                           generation: int | None = None) -> bool:
        return self._signal_leader(prefix_key_or_ticket, generation, finish=False)

    def finish_prefix_write(self, prefix_key_or_ticket: str | PrefixLeaderTicket, *,
                            generation: int | None = None) -> bool:
        return self._signal_leader(prefix_key_or_ticket, generation, finish=True)

    def is_sticky(self, prefix_key):
        with self._condition:
            self._prune_expired_leaders(now := self._clock(), prefix_key)
            self._sync_sticky(now)
            return prefix_key in self._leaders or now < self.sticky_until.get(prefix_key, 0)


class IdleSpendMeter:
    def __init__(self, *, clock=time.monotonic, idle=True):
        self._clock, self._lock = clock, threading.RLock()
        self._since, self.idle = clock(), idle
        self.idle_tokens = self.active_tokens = 0
        self.idle_seconds = self.active_seconds = 0.0

    def set_idle(self, idle=True):
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._since)  # A clock rollback cannot refund time.
            if self.idle:
                self.idle_seconds += elapsed
            else:
                self.active_seconds += elapsed
            self._since, self.idle = now, idle

    def set_active(self, active=True):
        self.set_idle(not active)

    def record_tokens(self, tokens: int):
        with self._lock:
            if type(tokens) is not int or tokens < 0:
                raise ValueError("nonnegative whole tokens required")
            if self.idle and tokens:
                self.idle_tokens += tokens
                raise QuotaBrokerError(E_FLEET_IDLE_SPEND)
            self.active_tokens += tokens

    def assert_idle_zero(self, elapsed_s=3600.0):
        with self._lock:
            self.set_idle(self.idle)
            if self.idle_tokens or not _finite_nonnegative(elapsed_s):
                raise QuotaBrokerError(E_FLEET_IDLE_SPEND)
            return self.idle_tokens


class QuotaBroker(PrefixLeaderGate):
    forbid_oauth_store_access = staticmethod(forbid_oauth_store_access)

    def __init__(self, policy: PolicyLock | None = None, *, state_path: Path | None = None,
                 override_card=None, override_approval=None, trusted_proposers=None, trusted_approvers=None,
                 replay_ledger=None, clock=time.monotonic):
        super().__init__(clock=clock)
        self._lock = threading.RLock()
        self._kinds, self._states = {}, {}
        self.idle_meter = IdleSpendMeter(clock=clock)
        if state_path is None:
            self._policy = PolicyLock(PolicyLock.PERSONAL_BYO if policy is None else policy)
            return
        from recursion_core.workspace import _durable_io as durable
        from recursion_core.fleet.wire_admission import verify_override_approval

        path, pid = Path(state_path), os.getpid()
        forbid_oauth_store_access(path)
        latch = durable.TaintLatch()
        with durable.locked_ledger(path, latch) as state:
            old = state.get("policy")
            if state and old not in tuple(PolicyLock):
                raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "invalid persisted policy")
            new = PolicyLock(policy if policy is not None else old or PolicyLock.PERSONAL_BYO)
            if old is not None and old != new:
                prior = state.get("pid")
                if type(prior) is not int or prior <= 0 or prior == pid:
                    raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "restart required to change policy")
                try:
                    ledger_path = getattr(replay_ledger, "_path", replay_ledger)
                    if isinstance(ledger_path, Path) and ledger_path.resolve() == path.resolve():
                        raise ValueError("separate replay ledger required")
                    verify_override_approval(override_card, override_approval, expected_action="quota.policy_change",
                                             expected_params={"from_policy": old, "to_policy": new.value},
                                             trusted_proposers=trusted_proposers, trusted_approvers=trusted_approvers,
                                             replay_ledger=replay_ledger)
                except (RuntimeError, ValueError, TypeError, KeyError, OSError, AttributeError) as exc:
                    raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "unverified policy change") from exc
            current = {"policy": new.value, "pid": pid}
            if state != current:
                durable.publish_ledger(path, current, latch, sync=durable.fsync_or_taint, replace=durable.replace_atomic)
            self._policy = new

    @property
    def policy(self):
        return self._policy

    def set_policy(self, policy, **kwargs):
        raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "policy lock is immutable on a running broker")

    def register_credential(self, cred_id: str, kind: CredKind):
        kind = CredKind(kind)
        with self._lock:
            if type(cred_id) is not str or not cred_id:
                raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL)
            if cred_id in self._kinds:
                if self._kinds[cred_id] != kind:
                    raise QuotaBrokerError(E_QUOTA_ACCOUNT_ROTATION)
                return
            if kind == CredKind.CONSUMER_CLI:
                if self._policy == PolicyLock.ENTERPRISE_COMMERCIAL:
                    raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED)
                if kind in self._kinds.values():
                    raise QuotaBrokerError(E_QUOTA_MULTI_CONSUMER)
            self._kinds[cred_id], self._states[cred_id] = kind, AimdState()

    def rotate_account(self, from_cred_id, to_cred_id):
        with self._lock:
            if self._kinds.get(to_cred_id) == CredKind.CONSUMER_CLI or (
                    self._kinds.get(from_cred_id) == CredKind.CONSUMER_CLI and to_cred_id not in self._kinds):
                raise QuotaBrokerError(E_QUOTA_ACCOUNT_ROTATION)
            self._state(from_cred_id)
            self._state(to_cred_id)
            return to_cred_id

    failover_credential = rotate_account

    def _state(self, cred_id):
        if type(cred_id) is not str or cred_id not in self._states:
            raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL)
        return self._states[cred_id]

    def state(self, cred_id):
        with self._lock:
            return replace(self._state(cred_id))

    def cwnd_sum(self):
        with self._lock:
            now = self._clock()
            return sum(math.floor(s.cwnd) for s in self._states.values() if now >= s.retry_after_until)

    def can_admit(self, cred_id):
        with self._lock:
            state = self._state(cred_id)
            return state.inflight < math.floor(state.cwnd) and self._clock() >= state.retry_after_until

    def acquire_slot(self, cred_id):
        with self._lock:
            if not self.can_admit(cred_id):
                raise QuotaBrokerError(E_QUOTA_BACKPRESSURE)
            self._state(cred_id).inflight += 1
            return self.state(cred_id)

    def release_slot(self, cred_id):
        with self._lock:
            state = self._state(cred_id)
            state.inflight = max(0, state.inflight - 1)

    def record_success(self, cred_id):
        with self._lock:
            state = self._state(cred_id)
            state.cwnd = min(state.cwnd_max, state.cwnd + 1.0 / state.cwnd)
            self.release_slot(cred_id)

    def record_throttle(self, cred_id, status_code, retry_after_s=0.0):
        with self._lock:
            state = self._state(cred_id)
            self.release_slot(cred_id)
            overloaded = status_code in (429, 529, "overload", "overloaded")
            if overloaded:
                state.cwnd = max(state.floor, state.cwnd / 2.0)
            if not _finite_nonnegative(retry_after_s):
                raise QuotaBrokerError(E_QUOTA_BACKPRESSURE, "invalid retry_after_s")
            if overloaded:
                state.retry_after_until = max(state.retry_after_until, self._clock() + retry_after_s)


def _contains_secret(result, secret):
    b64, ub64 = base64.b64encode(secret), base64.urlsafe_b64encode(secret)
    forms = (secret, b64, ub64, b64.rstrip(b"="), ub64.rstrip(b"="))
    hex_bytes = secret.hex().encode("ascii")
    texts = secret.decode("latin-1"), secret.decode("utf-8", "surrogateescape")
    pending, visited = [result], set()
    while pending:
        item = pending.pop()
        if type(item) is str:
            if any(text in item for text in texts):
                return True
            item = item.encode("utf-8", "surrogatepass")
        shape = type(item)
        if shape is bytes or shape is bytearray or shape is memoryview:
            raw = bytes(item)
            if hex_bytes in raw.lower() or any(form in raw for form in forms):
                return True
        elif shape is dict or shape is list or shape is tuple or shape is set or shape is frozenset:
            if id(item) not in visited:
                visited.add(id(item))
                pending.extend(item)
                if shape is dict:
                    pending.extend(item.values())
        elif item is not None and shape is not bool and shape is not int and shape is not float:
            return True  # An iterator, a view or an object can carry the secret unseen.
    return False


T = TypeVar("T")


class SecretBroker:
    """An instance has one authority. Inject a platform store or a mapping for offline use."""

    def __init__(self, backend=None, *, namespace="agent"):
        if namespace not in ("agent", "human"):
            raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED)
        self._namespace, self._backend, self._lock = namespace, backend, threading.RLock()

    @staticmethod
    def backend_name() -> str:
        return {"darwin": "macos_data_protection_keychain", "win32": "win32_lpac_broker"}.get(
            sys.platform, "linux_systemd_creds")

    def _key(self, name, namespace):
        if namespace != self._namespace or not isinstance(name, str) or not name:
            raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "separate signing authorities")
        if self._backend is None:
            raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL, self.backend_name())
        return namespace, name

    def store_secret(self, name: str, secret: bytes, *, namespace="agent"):
        # bytes(5) is five zero bytes, and an empty secret is in every result.
        if type(secret) is not bytes and type(secret) is not bytearray or not 0 < len(secret) <= MAX_SECRET_BYTES:
            raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL, "secret bytes required")
        with self._lock:
            self._backend[self._key(name, namespace)] = bytes(secret)

    def with_secret(self, name: str, fn: Callable[[bytes], T], *, namespace: str = "agent") -> T:
        with self._lock:
            key = self._key(name, namespace)
            try:
                secret = self._backend[key]
            except KeyError:
                raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL) from None
        # A callback can wait for another user of this broker, so it runs without the lock.
        result = fn(secret)
        if _contains_secret(result, secret):
            raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "secret material returned")
        return result
