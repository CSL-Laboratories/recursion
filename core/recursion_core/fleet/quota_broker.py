"""Credential admission, single-flight prefix writes and broker-local secrets."""
from __future__ import annotations

import enum
import hashlib
import json
import math
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TypeVar

E_QUOTA_POLICY_LOCKED = "E_QUOTA_POLICY_LOCKED"
E_QUOTA_MULTI_CONSUMER = "E_QUOTA_MULTI_CONSUMER"
E_QUOTA_ACCOUNT_ROTATION = "E_QUOTA_ACCOUNT_ROTATION"
E_QUOTA_ROTATION = E_QUOTA_ACCOUNT_ROTATION
E_QUOTA_OAUTH_EXTRACTION = "E_QUOTA_OAUTH_EXTRACTION"
E_QUOTA_PREFIX_FANOUT = "E_QUOTA_PREFIX_FANOUT"
E_FLEET_IDLE_SPEND = "E_FLEET_IDLE_SPEND"
E_QUOTA_BACKPRESSURE = "E_QUOTA_BACKPRESSURE"
E_QUOTA_NO_CREDENTIAL = "E_QUOTA_NO_CREDENTIAL"
T_STREAM_S = 120
GRACE_S = 120
CACHE_TTL_S = 300
K_MAX = 1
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


def forbid_oauth_store_access(path: str | Path):
    parts = str(path).casefold().replace("\\", "/").split("/")
    stores = (".claude", ".codex", "auth.json", ".credentials", "credentials.json", "oauth", "tokens.json")
    if any(part.strip().startswith(stores) for part in parts):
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
    return hashlib.sha256(model.encode() + system.encode() + tools_jcs + history).hexdigest()


class PrefixLeaderGate:
    """True elects a writer. A follower returning False may only use the cache."""

    compute_prefix_key = staticmethod(compute_prefix_key)

    def __init__(self, *, clock=time.monotonic):
        self._clock = clock
        self._condition = threading.Condition()
        self._leaders = {}
        self.sticky_until = {}

    def begin_prefix_write(self, prefix_key: str, *, allow_wait: bool = False, timeout_s: float = T_STREAM_S,
                           requested_k: int = 1) -> bool:
        if requested_k != K_MAX:
            raise QuotaBrokerError(E_QUOTA_PREFIX_FANOUT)
        with self._condition:
            leader = self._leaders.get(prefix_key)
            if leader is None:
                self._leaders[prefix_key] = threading.Event()
                self.sticky_until[prefix_key] = self._clock() + GRACE_S
                return True
            if not allow_wait:
                raise QuotaBrokerError(E_QUOTA_PREFIX_FANOUT)
            # A subsequent writer has its own signal. It cannot strand this follower.
            if not self._condition.wait_for(leader.is_set, timeout=max(0.0, timeout_s)):
                raise QuotaBrokerError(E_QUOTA_BACKPRESSURE, "prefix leader timed out")
            self.sticky_until[prefix_key] = self._clock() + GRACE_S
            return False

    def mark_cache_written(self, prefix_key):
        with self._condition:
            if prefix_key in self._leaders:
                self._leaders[prefix_key].set()
                self.sticky_until[prefix_key] = self._clock() + GRACE_S
                self._condition.notify_all()

    def finish_prefix_write(self, prefix_key):
        with self._condition:
            self.mark_cache_written(prefix_key)
            self._leaders.pop(prefix_key, None)

    def is_sticky(self, prefix_key):
        with self._condition:
            return prefix_key in self._leaders or self._clock() < self.sticky_until.get(prefix_key, 0)


class IdleSpendMeter:
    def __init__(self, *, clock=time.monotonic, idle=True):
        self._clock, self._lock = clock, threading.RLock()
        self._since, self.idle = clock(), idle
        self.idle_tokens = self.active_tokens = 0
        self.idle_seconds = self.active_seconds = 0.0

    def set_idle(self, idle=True):
        with self._lock:
            now = self._clock()
            if self.idle:
                self.idle_seconds += now - self._since
            else:
                self.active_seconds += now - self._since
            self._since, self.idle = now, idle

    def set_active(self, active=True):
        self.set_idle(not active)

    def record_tokens(self, tokens: int):
        with self._lock:
            if type(tokens) is not int or tokens < 0:
                raise ValueError("nonnegative whole tokens required")
            if self.idle and tokens:
                raise QuotaBrokerError(E_FLEET_IDLE_SPEND)
            self.active_tokens += tokens

    def assert_idle_zero(self, elapsed_s=3600.0):
        with self._lock:
            self.set_idle(self.idle)
            if self.idle_tokens or elapsed_s < 0:
                raise QuotaBrokerError(E_FLEET_IDLE_SPEND)
            return self.idle_tokens


class QuotaBroker(PrefixLeaderGate):
    forbid_oauth_store_access = staticmethod(forbid_oauth_store_access)

    def __init__(self, policy: PolicyLock | None = None, *, state_path: Path | None = None,
                 restart_confirmed=False, override_card=None, clock=time.monotonic):
        super().__init__(clock=clock)
        self._lock = threading.RLock()
        self._kinds, self._states = {}, {}
        self._policy = None
        self._path = Path(state_path) if state_path is not None else None
        self.idle_meter = IdleSpendMeter(clock=clock)
        self.set_policy(policy, restart_confirmed=restart_confirmed, override_card=override_card)

    @property
    def policy(self):
        return self._policy

    def set_policy(self, policy, *, restart_confirmed=False, override_card=None):
        from recursion_core.fleet.wire_admission import approved_override

        def choose(old):
            new = PolicyLock(policy if policy is not None else old or PolicyLock.PERSONAL_BYO)
            changing = any(p is not None and p != new for p in (old, self._policy))
            if changing and not (restart_confirmed is True and approved_override(override_card, require_verified=True)):
                raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED)
            if new == PolicyLock.ENTERPRISE_COMMERCIAL and CredKind.CONSUMER_CLI in self._kinds.values():
                raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "restart without consumer credentials")
            return new

        with self._lock:
            if self._path is None:
                self._policy = choose(self._policy)
                return
            from recursion_core.workspace import _durable_io as durable
            forbid_oauth_store_access(self._path)
            latch = durable.TaintLatch()
            with durable.locked_ledger(self._path, latch) as state:
                old = state.get("policy")
                if state and old not in tuple(PolicyLock):
                    raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "invalid persisted policy")
                new = choose(old)
                if new != old:
                    durable.publish_ledger(self._path, {"policy": new.value}, latch,
                                           sync=durable.fsync_or_taint, replace=durable.replace_atomic)
                self._policy = new

    def register_credential(self, cred_id: str, kind: CredKind):
        kind = CredKind(kind)
        with self._lock:
            if not cred_id:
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
        if cred_id not in self._states:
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
            if status_code in (429, 529, "overload", "overloaded"):
                state.cwnd = max(state.floor, state.cwnd / 2.0)
                delay = retry_after_s if type(retry_after_s) in (int, float) else 0.0
                state.retry_after_until = max(state.retry_after_until, self._clock() + max(0.0, delay))
            self.release_slot(cred_id)


T = TypeVar("T")


class SecretBroker:
    """An instance has one authority. Inject a platform store or a mapping for offline use."""

    def __init__(self, backend=None, *, namespace="agent"):
        if namespace not in ("agent", "human"):
            raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED)
        self._namespace = namespace
        self._backend = backend
        self._lock = threading.RLock()

    @staticmethod
    def backend_name() -> str:
        if sys.platform == "darwin":
            return "macos_data_protection_keychain"
        if sys.platform == "win32":
            return "win32_lpac_broker"
        return "linux_systemd_creds"

    def _key(self, name, namespace):
        if namespace != self._namespace or not isinstance(name, str) or not name:
            raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "separate signing authorities")
        if self._backend is None:
            raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL, self.backend_name())
        return namespace, name

    def store_secret(self, name: str, secret: bytes, *, namespace="agent"):
        with self._lock:
            key = self._key(name, namespace)
            self._backend[key] = bytes(secret)

    def with_secret(self, name: str, fn: Callable[[bytes], T], *, namespace: str = "agent") -> T:
        with self._lock:
            key = self._key(name, namespace)
            try:
                secret = self._backend[key]
            except KeyError:
                raise QuotaBrokerError(E_QUOTA_NO_CREDENTIAL) from None
            result = fn(secret)
            if result is secret or isinstance(result, (bytes, bytearray, memoryview)) and result == secret:
                raise QuotaBrokerError(E_QUOTA_POLICY_LOCKED, "raw secret returned")
            return result
