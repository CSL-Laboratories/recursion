"""Single zero-custody egress chokepoint for outbound direct-loop connections.

Every outbound connection from ``recursion_loop`` and ``local_uds`` passes through
``validate_egress`` before opening a socket: same-UID ``AF_UNIX`` sockets with
POSIX ``peercred`` checks, loopback HTTP for local servers, and allowlisted HTTPS
with bounded/cancellable DNS IP pinning, SSRF/proxy refusal, zero-custody auth
injection at socket write time, and ``shown_address`` redaction on all errors.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import contextlib
from dataclasses import dataclass, field, replace
import errno
import ipaddress
import os
from pathlib import Path
import re
import select
import selectors
import socket
import ssl
import stat
import sys
import threading
import time
from typing import Any

from recursion_core.child_env import policy as _policy
from recursion_core.child_env._egress_pool import (
    EgressConnectionPool, StalePooledWriteError, close_socket_quietly as _safe_shut, send_all_track_zero,
)
from recursion_core.control_transport.peercred import PeerCred, get_peer_cred
from recursion_core.shown_address import shown_address

__all__ = [
    "AuthProvider", "DEFAULT_ALLOWED_HTTPS_HOSTS", "DEFAULT_POLICY", "EgressBroker",
    "EgressCancelled", "EgressConnectionPool", "EgressPolicy", "EgressRefused", "EgressTarget",
    "EgressTimeout", "StalePooledWriteError", "bearer_auth_provider", "validate_egress",
    "validate_ip_address", "verify_uds_peer",
]

DEFAULT_ALLOWED_HTTPS_HOSTS: frozenset[str] = frozenset({
    "api.anthropic.com", "api.openai.com", "api.x.ai", "generativelanguage.googleapis.com",
})
_METADATA_HOSTS: frozenset[str] = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog", "metadata.azure.internal",
    "metadata.azure.com", "metadata.packet.net", "instance-data", "instance-data.ec2.internal",
})
_METADATA_V4 = (ipaddress.ip_network("169.254.169.254/32"), ipaddress.ip_network("169.254.170.2/32"),
                ipaddress.ip_network("100.100.100.200/32"))
_METADATA_V6 = (ipaddress.ip_network("fd00:ec2::254/128"),)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RFC1918_NETS = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
                 ipaddress.ip_network("192.168.0.0/16"))
_ULA_NET = ipaddress.ip_network("fc00::/7")
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
_NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"),
               ipaddress.ip_network("::/96"))

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE_RE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_HEADER_NAME_RE = re.compile(r"\A[A-Za-z0-9-]{1,64}\Z", re.ASCII)
_HEADER_VAL_RE = re.compile(r"\A[\x20-\x7e]{0,8192}\Z", re.ASCII)
_METHOD_RE = re.compile(r"\A[A-Z]{1,16}\Z", re.ASCII)
_REQ_PATH_RE = re.compile(r"\A/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,4096}\Z", re.ASCII)
_SAFE_TAG_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,64}\Z", re.ASCII)
_CRED_HEADERS = frozenset({"authorization", "x-api-key", "api-key", "x-goog-api-key"})
_SUBSCRIPTION_MARKS = ("sk-ant-oat",)
_SHOWN_SCHEMES = ("http", "https", "unix")
_MAX_TARGET_LEN = 2048
_CONNECT_IN_PROGRESS = frozenset({
    errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN,
    getattr(errno, "WSAEWOULDBLOCK", 10035), getattr(errno, "WSAEINPROGRESS", 10036),
})


def _safe_label(raw: object) -> str:
    """Format an error target safely via ``shown_address`` without exposing sign-in or path."""
    if not isinstance(raw, str) or not raw:
        return ""
    return raw if _SAFE_TAG_RE.fullmatch(raw) else shown_address(raw, schemes=_SHOWN_SCHEMES)


class EgressRefused(ValueError):
    """Outbound connection refused by egress policy. Never echoes secrets or raw addresses."""

    code = "address_refused"

    def __init__(self, cause: str, detail: str = "", *, _pre_shown: bool = False) -> None:
        safe_detail = detail if _pre_shown else _safe_label(detail)
        super().__init__(f"{cause}: {safe_detail}" if safe_detail else cause)
        self.cause, self.target = cause, safe_detail

    def __repr__(self) -> str:
        return f"EgressRefused(cause={self.cause!r}, target={self.target!r})"


class EgressCancelled(RuntimeError):
    """Outbound egress check or DNS lookup aborted because cancellation was requested."""


class EgressTimeout(TimeoutError):
    """Outbound egress check or DNS lookup exceeded its deadline."""


def _egress_err(cause: str, shown: str = "") -> EgressRefused:
    return EgressRefused(cause, shown, _pre_shown=True)


@dataclass(frozen=True, slots=True)
class EgressTarget:
    """Validated outbound destination returned by ``validate_egress``."""

    transport: str
    scheme: str
    host: str
    port: int
    path: str
    origin: str = field(repr=False)
    uds_path: str | None = field(default=None, repr=False)
    resolved_ips: tuple[str, ...] = ()
    proxy_required: bool = False

    def __repr__(self) -> str:
        shown = shown_address(self.origin, schemes=_SHOWN_SCHEMES) if self.origin else ""
        return f"EgressTarget(transport={self.transport!r}, scheme={self.scheme!r}, port={self.port!r}, shown={shown!r})"


@dataclass(frozen=True, slots=True)
class EgressPolicy:
    """Immutable egress allowlist and transport policy."""

    allowed_https_hosts: frozenset[str] = DEFAULT_ALLOWED_HTTPS_HOSTS
    allow_loopback_http: bool = True
    allow_uds: bool = True
    allow_https: bool = True
    require_same_uid_uds: bool = True
    resolve_dns: bool = True
    proxy_env: Mapping[str, str] | None = field(default=None, repr=False)

    def normalized_https_hosts(self) -> frozenset[str]:
        return frozenset(h.lower().rstrip(".") for h in self.allowed_https_hosts if isinstance(h, str) and h)


DEFAULT_POLICY = EgressPolicy()
AuthProvider = Callable[[EgressTarget], tuple[str, str] | None]
Resolver = Callable[[str, int], Sequence[str]]


def bearer_auth_provider(secret_fn: Callable[[], str | None], *,
                         header_name: str = "authorization", scheme: str = "Bearer") -> AuthProvider:
    """Build a zero-custody auth provider fetching an ephemeral secret per request."""
    if not callable(secret_fn):
        raise TypeError("secret_fn must be callable")
    name = header_name.lower() if isinstance(header_name, str) else ""
    if name not in _CRED_HEADERS:
        raise ValueError("header_name must be an allowed credential header")
    if not isinstance(scheme, str) or (scheme and not re.fullmatch(r"[A-Za-z0-9._-]+", scheme, re.ASCII)):
        raise ValueError("scheme must be an ASCII token or empty")

    def provide(target: EgressTarget) -> tuple[str, str] | None:
        secret = secret_fn()
        if secret is None:
            return None
        if not isinstance(secret, str) or not secret:
            raise EgressRefused("credential_missing", shown_address(target.origin, schemes=_SHOWN_SCHEMES))
        return (name, f"{scheme} {secret}" if scheme else secret)

    return provide


def validate_ip_address(raw_ip: str) -> str | None:
    """Return an SSRF refusal cause when ``raw_ip`` is non-public or blocked, else None."""
    try:
        addr = ipaddress.ip_address(raw_ip.strip("[]"))
    except ValueError:
        return "ip_malformed"
    if isinstance(addr, ipaddress.IPv6Address):
        if any(addr in net for net in _METADATA_V6): return "ssrf_metadata_refused"
        if addr.ipv4_mapped is not None: return validate_ip_address(str(addr.ipv4_mapped))
        if addr.is_loopback: return "ssrf_loopback_refused"
        if any(addr in net for net in _NAT64_NETS): return "ssrf_reserved_ip_refused"
        if addr in _LINK_LOCAL_V6 or addr.is_link_local: return "ssrf_link_local_refused"
        if addr in _ULA_NET or addr.is_private: return "ssrf_private_ip_refused"
        return "ssrf_reserved_ip_refused" if (addr.is_unspecified or addr.is_multicast or addr.is_reserved or not addr.is_global) else None
    if any(addr in net for net in _METADATA_V4): return "ssrf_metadata_refused"
    if addr in _LINK_LOCAL_V4 or addr.is_link_local: return "ssrf_link_local_refused"
    if addr in _CGNAT_NET: return "ssrf_cgnat_refused"
    if addr.is_loopback: return "ssrf_loopback_refused"
    if addr.is_unspecified: return "ssrf_reserved_ip_refused"
    if any(addr in net for net in _RFC1918_NETS) or addr.is_private: return "ssrf_private_ip_refused"
    return "ssrf_reserved_ip_refused" if (addr.is_multicast or addr.is_reserved or not addr.is_global) else None


def _parse_ip(bare_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(bare_host)
    except ValueError:
        return None


def _is_canonical_loopback(host: str, *, parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
                           _parsed_bare: str | None = None) -> bool:
    """``parsed_ip`` is ``_parse_ip(_parsed_bare)``, reused only when the text parsed here is exactly ``_parsed_bare``."""
    lowered = host.lower()
    if lowered.startswith("[") and lowered.endswith("]"):
        inner = lowered[1:-1]
        addr = parsed_ip if _parsed_bare is not None and inner == _parsed_bare else _parse_ip(inner)
        return isinstance(addr, ipaddress.IPv6Address) and addr.is_loopback
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if bare == "localhost":
        return True
    addr = parsed_ip if _parsed_bare is not None and bare == _parsed_bare else _parse_ip(bare)
    return isinstance(addr, ipaddress.IPv4Address) and addr.is_loopback


_PROXY_CHECKS = ((_policy.VALUE_URLS, ("http", "https")), (_policy.VALUE_ALL_PROXY, _policy._ALL_PROXY_SCHEMES))
_PROXY_PROBE_KEYS = (*_policy.VALUE_URLS, *_policy.VALUE_ALL_PROXY, *_policy.NO_PROXY_NAMES)
_WIN_PROXY_PROBE_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


def _check_proxy_env(env: Mapping[str, str] | None, target_host: str, scheme: str, *, is_loopback: bool) -> bool:
    """Validate proxy/NO_PROXY env; return True when an applicable proxy covers this destination."""
    if not env: return False
    probe = _WIN_PROXY_PROBE_KEYS if (os.name == "nt" and env is getattr(os, "environ", None)) else _PROXY_PROBE_KEYS
    for var_key in probe:
        if var_key in env: break
    else: return False
    active_vars: set[str] = set()
    for names, schemes in _PROXY_CHECKS:
        for var_key in names:
            val = env.get(var_key)
            if not val: continue
            if not isinstance(val, str) or "\0" in val: raise EgressRefused("proxy_malformed", "proxy")
            cause = _policy._unsafe_proxy(val, schemes)
            if cause is not None: raise EgressRefused(cause, "proxy")
            active_vars.add(var_key.lower())
    no_proxy_lists: list[tuple[str, str]] = []
    for var_key in _policy.NO_PROXY_NAMES:
        if var_key not in env: continue
        val = env[var_key]
        if not isinstance(val, str) or any("\0" in entry for entry in _policy._no_proxy_entries(val)):
            raise EgressRefused("no_proxy_unparseable", "no_proxy")
        no_proxy_lists.append((var_key, val))
    if active_vars and no_proxy_lists:
        hosts = () if (is_loopback or not target_host) else (target_host,)
        bypass = _policy._no_proxy_bypass(no_proxy_lists, hosts)
        if bypass is not None: raise EgressRefused(bypass.cause, "no_proxy")
        if target_host and not is_loopback:
            for _var_key, val in no_proxy_lists:
                found = _policy._no_proxy_route_bypass(val, target_host)
                if found is not None: raise EgressRefused(found[1], "no_proxy")
    if scheme == "unix" or not active_vars or not (("all_proxy" in active_vars) or (f"{scheme}_proxy" in active_vars)):
        return False
    if is_loopback and target_host:
        for _var_key, val in no_proxy_lists:
            found = _policy._no_proxy_route_bypass(val, target_host)
            if found is not None and found[1] == "no_proxy_route_host": return False
    return True


def _validate_uds(target: str, policy: EgressPolicy) -> EgressTarget:
    shown = shown_address(target, schemes=_SHOWN_SCHEMES)
    if not policy.allow_uds:
        raise _egress_err("uds_disabled", shown)
    raw_path = target[7:] if target.startswith("unix://") else target[5:] if target.startswith("unix:") else ""
    if not raw_path or any(ch in raw_path for ch in ("?", "#", "@", "\0")) or _CONTROL_RE.search(raw_path) or _SURROGATE_RE.search(raw_path):
        raise _egress_err("uds_path_malformed", shown)
    if not raw_path.startswith("/") or ".." in Path(raw_path).parts:
        raise _egress_err("uds_path_unsafe", shown)
    if _policy._PERSPECTIVE.match(raw_path):
        raise _egress_err("uds_path_perspective", shown)
    euid_fn = getattr(os, "geteuid", None)
    if getattr(socket, "AF_UNIX", None) is None or os.name == "nt" or euid_fn is None:
        raise _egress_err("uds_unsupported", shown)
    euid = euid_fn()
    clean_path = raw_path.rstrip("/")
    if not clean_path or clean_path == "/":
        raise _egress_err("uds_path_malformed", shown)
    real_parent, missing_parent, parent_cause = _policy._resolve(os.path.dirname(clean_path))
    if parent_cause is not None or missing_parent or real_parent is None or not _policy._owned_chain(real_parent):
        raise _egress_err("uds_parent_unsafe", shown)
    leaf_path = os.path.join(real_parent, os.path.basename(clean_path))
    try:
        st = os.lstat(leaf_path)
    except OSError:
        raise _egress_err("uds_missing", shown) from None
    if stat.S_ISLNK(st.st_mode):
        raise _egress_err("uds_symlink_refused", shown)
    if not stat.S_ISSOCK(st.st_mode):
        raise _egress_err("uds_not_socket", shown)
    if st.st_mode & 0o022:
        raise _egress_err("uds_permissions_unsafe", shown)
    if policy.require_same_uid_uds and st.st_uid != euid:
        raise _egress_err("uds_uid_mismatch", shown)
    return EgressTarget("uds", "unix", "", 0, "/v1/chat/completions", f"unix://{leaf_path}", uds_path=leaf_path)


def _default_resolver(host: str, port: int) -> tuple[str, ...]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise EgressRefused("dns_lookup_failed", "dns") from None
    seen: list[str] = []
    for _fam, _kind, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in seen:
            seen.append(ip_str)
    return tuple(seen)


def _check_egress_control(
    cancel_event: Any, deadline_at: float | None, clock: Callable[[], float], stage: str,
) -> float | None:
    if cancel_event is not None and cancel_event.is_set():
        raise EgressCancelled(f"egress {stage} cancelled")
    if deadline_at is None:
        return None
    rem = deadline_at - clock()
    if rem <= 0:
        raise EgressTimeout(f"egress {stage} timeout")
    return rem


def _run_resolver_bounded(
    fn: Resolver, bare_host: str, port: int, *,
    cancel_event: Any = None, timeout_s: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[str, ...]:
    if timeout_s is not None and not (timeout_s > 0):
        raise EgressTimeout("egress dns timeout")
    deadline_at = clock() + float(timeout_s) if timeout_s is not None else None
    _check_egress_control(cancel_event, deadline_at, clock, "dns")
    if cancel_event is None and deadline_at is None:
        return tuple(fn(bare_host, port))
    done = threading.Event()
    box: dict[str, Any] = {}

    def _lookup() -> None:
        try:
            box["ips"] = tuple(fn(bare_host, port))
        except BaseException as exc:  # noqa: BLE001 - re-raised to caller
            box["err"] = exc
        finally:
            done.set()

    threading.Thread(target=_lookup, name="recursion-dns-lookup", daemon=True).start()
    while not done.is_set():
        rem = _check_egress_control(cancel_event, deadline_at, clock, "dns")
        done.wait(0.02 if rem is None else min(0.02, rem))
    _check_egress_control(cancel_event, deadline_at, clock, "dns")
    if "err" in box:
        raise box["err"]
    return box["ips"]


def _lookup_and_pin_ips(bare_host: str, port: int, resolver: Resolver | None, shown: str, *,
                        cancel_event: Any = None, timeout_s: float | None = None,
                        clock: Callable[[], float] = time.monotonic) -> tuple[str, ...]:
    raw_ips = _run_resolver_bounded(resolver or _default_resolver, bare_host, port,
                                    cancel_event=cancel_event, timeout_s=timeout_s, clock=clock)
    if not raw_ips:
        raise _egress_err("dns_lookup_empty", shown)
    validated: list[str] = []
    for candidate in raw_ips:
        if not isinstance(candidate, str) or not candidate:
            raise _egress_err("dns_lookup_invalid", shown)
        ip_cause = validate_ip_address(candidate)
        if ip_cause is not None:
            raise _egress_err(ip_cause, shown)
        validated.append(str(ipaddress.ip_address(candidate.strip("[]"))))
    return tuple(validated)


def validate_egress(target: object, *, policy: EgressPolicy = DEFAULT_POLICY,
                    env: Mapping[str, str] | None = None, resolver: Resolver | None = None,
                    cancel_event: Any = None, timeout_s: float | None = None,
                    clock: Callable[[], float] = time.monotonic) -> EgressTarget:
    """Validate an outbound URL or ``unix://`` UDS target before any socket is created."""
    if type(policy) is not EgressPolicy:
        raise TypeError("policy must be an EgressPolicy")
    if not isinstance(target, str) or not target or len(target) > _MAX_TARGET_LEN:
        raise EgressRefused("target_malformed")
    shown = shown_address(target, schemes=_SHOWN_SCHEMES)
    if _CONTROL_RE.search(target) or _SURROGATE_RE.search(target) or any(ch.isspace() for ch in target):
        raise _egress_err("target_malformed", shown)
    effective_env = env if env is not None else policy.proxy_env
    if target.lower().startswith("unix:"):
        _check_proxy_env(effective_env, "", "unix", is_loopback=True)
        return _validate_uds(target, policy)
    cause = _policy._unsafe_base_url(target)
    if cause is not None:
        raise _egress_err(cause, shown)
    match = _policy._BASE_URL.match(target)
    if match is None:
        raise _egress_err("base_url_malformed", shown)
    scheme = match["scheme"].lower()
    host_lower = match["host"].lower()
    bare_host = host_lower[1:-1] if host_lower.startswith("[") else host_lower.rstrip(".")
    port = int(match["port"]) if match["port"] is not None else (443 if scheme == "https" else 80)
    path = match["path"] or ""
    canonical_ip = _parse_ip(bare_host)
    if canonical_ip is None and _policy._host_addresses(bare_host):
        raise _egress_err("host_obfuscated", shown)
    if scheme == "http":
        if not _is_canonical_loopback(host_lower, parsed_ip=canonical_ip, _parsed_bare=bare_host):
            raise _egress_err("plaintext_http_refused", shown)
        if not policy.allow_loopback_http:
            raise _egress_err("loopback_http_disabled", shown)
        proxy_req = _check_proxy_env(effective_env, bare_host, "http", is_loopback=True)
        dial_ip = str(canonical_ip) if canonical_ip is not None else "127.0.0.1"
        label = f"[{dial_ip}]" if ":" in dial_ip else bare_host
        return EgressTarget("loopback_http", "http", bare_host, port, path, f"http://{label}:{port}",
                            resolved_ips=(dial_ip,), proxy_required=proxy_req)
    if scheme != "https":
        raise _egress_err("scheme_refused", shown)
    if not policy.allow_https:
        raise _egress_err("https_disabled", shown)
    if bare_host in _METADATA_HOSTS:
        raise _egress_err("ssrf_metadata_refused", shown)
    if canonical_ip is not None:
        ip_cause = validate_ip_address(str(canonical_ip))
        if ip_cause is not None:
            raise _egress_err(ip_cause, shown)
    if bare_host not in policy.normalized_https_hosts():
        raise _egress_err("https_host_not_allowlisted", shown)
    proxy_req = _check_proxy_env(effective_env, bare_host, "https", is_loopback=False)
    pinned_ips: tuple[str, ...] = (str(canonical_ip),) if canonical_ip is not None else ()
    if not pinned_ips and (resolver is not None or policy.resolve_dns):
        pinned_ips = _lookup_and_pin_ips(bare_host, port, resolver, shown,
                                         cancel_event=cancel_event, timeout_s=timeout_s, clock=clock)
    label = f"[{bare_host}]" if ":" in bare_host else bare_host
    port_part = "" if port == 443 else f":{port}"
    return EgressTarget("https", "https", bare_host, port, path, f"https://{label}{port_part}",
                        resolved_ips=pinned_ips, proxy_required=proxy_req)


def verify_uds_peer(sock: socket.socket, *, expected_uid: int | None = None) -> PeerCred:
    """Verify peer UID on a connected AF_UNIX socket via ``peercred.get_peer_cred``."""
    euid_fn = getattr(os, "geteuid", None)
    want_uid = expected_uid if expected_uid is not None else (euid_fn() if euid_fn is not None else None)
    if want_uid is None:
        raise EgressRefused("uds_peercred_unsupported")
    try:
        cred = get_peer_cred(sock)
    except OSError:
        raise EgressRefused("uds_peercred_failed") from None
    if cred.uid != want_uid:
        raise EgressRefused("uds_peer_uid_mismatch")
    return cred


_FORBIDDEN_REQ_HEADERS = frozenset({"transfer-encoding", "te", "upgrade", "expect"})


def _validate_header_pair(raw_name: object, raw_value: object, *, allow_credential: bool) -> tuple[str, str]:
    if type(raw_name) is not str or not _HEADER_NAME_RE.fullmatch(raw_name):
        raise EgressRefused("header_name_invalid")
    name = raw_name.lower()
    if not allow_credential and name in _CRED_HEADERS:
        raise EgressRefused("credential_header_must_use_provider", name)
    if name in _FORBIDDEN_REQ_HEADERS:
        raise EgressRefused("header_not_allowed", name)
    if type(raw_value) is not str or not _HEADER_VAL_RE.fullmatch(raw_value):
        raise EgressRefused("header_value_invalid", name)
    if any(mark in raw_value.lower() for mark in _SUBSCRIPTION_MARKS):
        raise EgressRefused("subscription_token_refused", name)
    return name, raw_value


def _format_http_request(target: EgressTarget, method: str, path: str,
                         headers: Mapping[str, str] | Sequence[tuple[str, str]], body: bytes, *,
                         auth_provider: AuthProvider | None = None) -> bytes:
    shown = shown_address(target.origin, schemes=_SHOWN_SCHEMES)
    if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
        raise _egress_err("http_method_invalid", shown)
    if not isinstance(path, str) or not _REQ_PATH_RE.fullmatch(path):
        raise _egress_err("http_path_invalid", shown)
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes")
    pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    clean: dict[str, str] = {}
    for pair in pairs:
        if type(pair) is not tuple or len(pair) != 2:
            raise _egress_err("header_malformed", shown)
        name, val = _validate_header_pair(pair[0], pair[1], allow_credential=False)
        if name in clean:
            raise EgressRefused("header_duplicate", name)
        clean[name] = val
    if target.transport == "uds":
        host_header = "localhost"
    elif target.transport == "https" and target.port == 443:
        host_header = f"[{target.host}]" if ":" in target.host else target.host
    else:
        host_header = f"[{target.host}]:{target.port}" if ":" in target.host else f"{target.host}:{target.port}"
    clean.setdefault("host", host_header)
    clean.setdefault("connection", "close")
    clean.setdefault("accept", "text/event-stream, application/json")
    clean.setdefault("user-agent", "recursion-core/1.0")
    if body or method == "POST":
        clean["content-length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1", *(f"{n}: {clean[n]}" for n in sorted(clean))]
    if auth_provider is not None:
        injected = auth_provider(target)
        if injected is not None:
            if type(injected) is not tuple or len(injected) != 2:
                raise _egress_err("auth_provider_malformed", shown)
            auth_name, auth_val = _validate_header_pair(injected[0], injected[1], allow_credential=True)
            if auth_name not in _CRED_HEADERS:
                raise EgressRefused("auth_provider_header_not_allowed", auth_name)
            lines.append(f"{auth_name}: {auth_val}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + bytes(body)


def _default_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode, ctx.minimum_version = True, ssl.CERT_REQUIRED, ssl.TLSVersion.TLSv1_2
    return ctx


def _has_selectable_fd(sock: socket.socket) -> bool:
    fileno = getattr(sock, "fileno", None)
    if not callable(fileno): return False
    try: fd = fileno()
    except (OSError, TypeError, ValueError): return False
    return type(fd) is int and fd >= 0


def _need_rem(cancel_event: Any, deadline: float, clock: Callable[[], float], stage: str) -> float:
    rem = _check_egress_control(cancel_event, deadline, clock, stage)
    assert rem is not None
    return rem


def _wait_socket(sock: socket.socket, events: int, timeout_s: float, *, connect: bool = False) -> bool:
    if connect and sys.platform == "win32":
        _r, wlist, xlist = select.select([], [sock], [sock], timeout_s)
        return bool(wlist or xlist)
    with selectors.DefaultSelector() as sel:
        sel.register(sock, events)
        return bool(sel.select(timeout_s))


def _connect_socket(sock: socket.socket, addr: Any, deadline: float, *,
                    cancel_event: Any, clock: Callable[[], float]) -> None:
    rem = _need_rem(cancel_event, deadline, clock, "connect")
    if cancel_event is None or not callable(getattr(sock, "connect_ex", None)) or not _has_selectable_fd(sock):
        sock.settimeout(rem)
        try:
            sock.connect(addr)
        except (TimeoutError, socket.timeout):
            if cancel_event is not None and cancel_event.is_set():
                raise EgressCancelled("egress connect cancelled") from None
            raise EgressTimeout("egress connect timeout") from None
        return
    sock.setblocking(False)
    err = sock.connect_ex(addr)
    if err in _CONNECT_IN_PROGRESS:
        while True:
            rem = _need_rem(cancel_event, deadline, clock, "connect")
            if _wait_socket(sock, selectors.EVENT_WRITE, min(0.02, rem), connect=True):
                err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                break
    if err != 0:
        raise OSError(err, os.strerror(err))
    sock.settimeout(max(0.001, _need_rem(cancel_event, deadline, clock, "connect")))


def _wrap_tls(ctx: ssl.SSLContext, raw_sock: socket.socket, server_hostname: str,
              deadline: float, *, cancel_event: Any, clock: Callable[[], float]) -> socket.socket:
    rem_tls = _need_rem(cancel_event, deadline, clock, "tls")
    if cancel_event is None:
        raw_sock.settimeout(rem_tls)
        try:
            return ctx.wrap_socket(raw_sock, server_hostname=server_hostname)
        except (TimeoutError, socket.timeout):
            raise EgressTimeout("egress tls timeout") from None
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=server_hostname, do_handshake_on_connect=False)
    try:
        if not callable(getattr(tls_sock, "do_handshake", None)) or not _has_selectable_fd(tls_sock):
            return tls_sock
        tls_sock.setblocking(False)
        while True:
            rem = _need_rem(cancel_event, deadline, clock, "tls")
            try:
                tls_sock.do_handshake()
                break
            except ssl.SSLWantReadError:
                _wait_socket(tls_sock, selectors.EVENT_READ, min(0.02, rem))
            except ssl.SSLWantWriteError:
                _wait_socket(tls_sock, selectors.EVENT_WRITE, min(0.02, rem))
        tls_sock.settimeout(max(0.001, _need_rem(cancel_event, deadline, clock, "tls")))
        return tls_sock
    except BaseException:
        _safe_shut(tls_sock)
        raise


def _dial_pinned_ips(pinned_ips: tuple[str, ...], port: int, timeout_s: float, *,
                     cancel_event: Any = None, clock: Callable[[], float] = time.monotonic) -> socket.socket:
    """Connect strictly to validated pinned IP literals, enforcing timeout and cancellation."""
    if not pinned_ips:
        raise EgressRefused("dns_pin_required")
    deadline = clock() + max(0.001, float(timeout_s))
    last_err: OSError | None = None
    for dial_ip in pinned_ips:
        _check_egress_control(cancel_event, deadline, clock, "connect")
        raw_sock = socket.socket(socket.AF_INET6 if ":" in dial_ip else socket.AF_INET, socket.SOCK_STREAM)
        try:
            _connect_socket(raw_sock, (dial_ip, port), deadline, cancel_event=cancel_event, clock=clock)
            with contextlib.suppress(OSError):
                raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return raw_sock
        except (EgressCancelled, EgressTimeout):
            _safe_shut(raw_sock); raise
        except OSError as exc:
            _safe_shut(raw_sock); last_err = exc
        except BaseException:
            _safe_shut(raw_sock); raise
    assert last_err is not None
    raise last_err


def _send_all_cancellable(sock: socket.socket, data: bytes, *,
                          cancel_event: Any, timeout_s: float | None,
                          clock: Callable[[], float], track_zero_send: bool = False) -> None:
    if timeout_s is not None and not (timeout_s > 0):
        raise EgressTimeout("egress write timeout")
    deadline_at = clock() + float(timeout_s) if timeout_s is not None else None
    rem0 = _check_egress_control(cancel_event, deadline_at, clock, "write")
    if cancel_event is None or not callable(getattr(sock, "send", None)) or not _has_selectable_fd(sock):
        if deadline_at is not None and callable(getattr(sock, "settimeout", None)):
            sock.settimeout(max(0.001, _need_rem(cancel_event, deadline_at, clock, "write")))
        try:
            if track_zero_send and callable(getattr(sock, "send", None)):
                send_all_track_zero(sock, data, deadline_at=deadline_at, clock=clock)
            else:
                sock.sendall(data)
        except (TimeoutError, socket.timeout):
            if cancel_event is not None and cancel_event.is_set():
                raise EgressCancelled("egress write cancelled") from None
            raise EgressTimeout("egress write timeout") from None
        return
    view, sent, total = memoryview(data), 0, len(data)
    if total == 0: return
    prev_timeout = sock.gettimeout() if callable(getattr(sock, "gettimeout", None)) else None
    if total <= 65536 and prev_timeout is not None and 0.0 < prev_timeout <= 0.05 and (rem0 is None or rem0 >= prev_timeout):
        try: written = sock.send(view)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError, TimeoutError, socket.timeout): written = -1
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            if track_zero_send: raise StalePooledWriteError("pooled socket closed before write") from None
            raise
        if written == total: return
        if written == 0:
            if track_zero_send: raise StalePooledWriteError("pooled socket closed before write")
            raise BrokenPipeError("socket connection broken during write")
        if written > 0: sent = written
    sock.setblocking(False)
    try:
        while sent < total:
            rem = _check_egress_control(cancel_event, deadline_at, clock, "write")
            wait_s = 0.02 if rem is None else min(0.02, rem)
            try: written = sock.send(view[sent:sent + 65536])
            except ssl.SSLWantReadError: _wait_socket(sock, selectors.EVENT_READ, wait_s); continue
            except (ssl.SSLWantWriteError, BlockingIOError): _wait_socket(sock, selectors.EVENT_WRITE, wait_s); continue
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                if sent == 0 and track_zero_send: raise StalePooledWriteError("pooled socket closed before write") from None
                raise
            if written == 0:
                if sent == 0 and track_zero_send: raise StalePooledWriteError("pooled socket closed before write")
                raise BrokenPipeError("socket connection broken during write")
            sent += written
    finally:
        with contextlib.suppress(OSError):
            sock.settimeout(max(0.001, deadline_at - clock()) if deadline_at is not None else prev_timeout)


class EgressBroker:
    """Zero-custody egress broker gating every outbound socket open, pool reuse, and HTTP write."""

    def __init__(self, policy: EgressPolicy = DEFAULT_POLICY, *,
                 pool: EgressConnectionPool | None = None, keep_alive: bool = True) -> None:
        if type(policy) is not EgressPolicy: raise TypeError("policy must be an EgressPolicy")
        if pool is not None and not isinstance(pool, EgressConnectionPool):
            raise TypeError("pool must be an EgressConnectionPool or None")
        self._policy = policy
        self._conn_pool = pool if pool is not None else (EgressConnectionPool() if keep_alive else None)

    @property
    def policy(self) -> EgressPolicy: return self._policy
    @property
    def pool(self) -> EgressConnectionPool | None: return self._conn_pool
    def close(self) -> None:
        if self._conn_pool is not None: self._conn_pool.close()
    def __enter__(self) -> EgressBroker: return self
    def __exit__(self, *exc: object) -> None: self.close()

    def __repr__(self) -> str:
        p = self._policy
        return (f"EgressBroker(allow_uds={p.allow_uds!r}, allow_loopback_http={p.allow_loopback_http!r}, "
                f"allow_https={p.allow_https!r}, https_hosts={len(p.allowed_https_hosts)})")

    def validate(self, target: object, *, env: Mapping[str, str] | None = None,
                 resolver: Resolver | None = None, cancel_event: Any = None,
                 timeout_s: float | None = None, clock: Callable[[], float] = time.monotonic) -> EgressTarget:
        return validate_egress(target, policy=self._policy, env=env, resolver=resolver,
                               cancel_event=cancel_event, timeout_s=timeout_s, clock=clock)

    def _pool_key(self, target: EgressTarget, ssl_context: ssl.SSLContext | None) -> Any:
        return None if self._conn_pool is None else self._conn_pool.make_key(
            target, ssl_context=ssl_context, ssl_factory_id=id(ssl.create_default_context),
        )

    def take_pooled_flag(self, sock: socket.socket | None) -> bool:
        return self._conn_pool.take_pooled_flag(sock) if self._conn_pool is not None else False

    def release_socket(self, sock: socket.socket, target: EgressTarget, *, reusable: bool,
                       ssl_context: ssl.SSLContext | None = None,
                       clock: Callable[[], float] = time.monotonic) -> bool:
        """Return a cleanly drained HTTP/1.1 keep-alive socket to the pool under its open-time key, or close it."""
        pool = self._conn_pool
        open_key = pool.take_open_key(sock) if pool is not None else None
        if reusable and pool is not None and open_key is not None and self._pool_key(target, ssl_context) == open_key:
            return pool.checkin(open_key, sock, ssl_context=ssl_context, now=clock())
        _safe_shut(sock); return False

    def open_socket(self, target: object, *, timeout_s: float = 10.0,
                    env: Mapping[str, str] | None = None, resolver: Resolver | None = None,
                    ssl_context: ssl.SSLContext | None = None, cancel_event: Any = None,
                    clock: Callable[[], float] = time.monotonic,
                    allow_pooled: bool = False) -> tuple[socket.socket, EgressTarget]:
        """Validate ``target`` with mandatory IP pinning and proxy enforcement, then connect or reuse."""
        if not (timeout_s > 0): raise EgressTimeout("egress connect timeout")
        deadline_at = clock() + float(timeout_s)
        _check_egress_control(cancel_event, deadline_at, clock, "connect")
        strict_policy = self._policy if self._policy.resolve_dns else replace(self._policy, resolve_dns=True)
        validated = validate_egress(target, policy=strict_policy, env=env, resolver=resolver,
                                    cancel_event=cancel_event, timeout_s=timeout_s, clock=clock)
        shown = shown_address(validated.origin, schemes=_SHOWN_SCHEMES)
        if validated.proxy_required: raise _egress_err("proxy_not_supported", shown)
        rem_s = _need_rem(cancel_event, deadline_at, clock, "connect")
        pool = self._conn_pool
        open_key = self._pool_key(validated, ssl_context) if pool is not None else None
        if allow_pooled and pool is not None and open_key is not None:
            pooled = pool.checkout(open_key, ssl_context=ssl_context, now=clock())
            if pooled is not None:
                if validated.transport == "uds" and self._policy.require_same_uid_uds:
                    try: verify_uds_peer(pooled)
                    except EgressRefused: pool.take_open_key(pooled); _safe_shut(pooled); pooled = None
                if pooled is not None: return pooled, validated
        if validated.transport == "uds":
            af_unix = getattr(socket, "AF_UNIX", None)
            if af_unix is None or validated.uds_path is None: raise _egress_err("uds_unsupported", shown)
            sock = socket.socket(af_unix, socket.SOCK_STREAM)
            try:
                _connect_socket(sock, validated.uds_path, deadline_at, cancel_event=cancel_event, clock=clock)
                if self._policy.require_same_uid_uds: verify_uds_peer(sock)
                if pool is not None and open_key is not None and self._pool_key(validated, ssl_context) == open_key:
                    pool.track_open(sock, open_key, from_pool=False)
                return sock, validated
            except BaseException:
                _safe_shut(sock); raise
        raw_sock = _dial_pinned_ips(validated.resolved_ips, validated.port, rem_s,
                                    cancel_event=cancel_event, clock=clock)
        if validated.transport == "loopback_http":
            if pool is not None: pool.track_open(raw_sock, open_key, from_pool=False)
            return raw_sock, validated
        ctx = ssl_context or _default_ssl_context()
        try:
            tls_sock = _wrap_tls(ctx, raw_sock, validated.host, deadline_at,
                                 cancel_event=cancel_event, clock=clock)
        except BaseException:
            _safe_shut(raw_sock); raise
        if pool is not None: pool.track_open(tls_sock, open_key, from_pool=False)
        return tls_sock, validated

    def write_http_request(self, sock: socket.socket, target: EgressTarget, method: str, path: str,
                           headers: Mapping[str, str] | Sequence[tuple[str, str]], body: bytes, *,
                           auth_provider: AuthProvider | None = None, cancel_event: Any = None,
                           timeout_s: float | None = None, clock: Callable[[], float] = time.monotonic,
                           track_zero_send: bool = False) -> None:
        """Write an HTTP/1.1 request to ``sock`` with zero-custody auth injection and cancellation."""
        if timeout_s is not None and not (timeout_s > 0):
            raise EgressTimeout("egress write timeout")
        deadline_at = clock() + float(timeout_s) if timeout_s is not None else None
        _check_egress_control(cancel_event, deadline_at, clock, "write")
        raw = _format_http_request(target, method, path, headers, body, auth_provider=auth_provider)
        rem = _check_egress_control(cancel_event, deadline_at, clock, "write")
        _send_all_cancellable(sock, raw, cancel_event=cancel_event, timeout_s=rem, clock=clock,
                              track_zero_send=track_zero_send)
