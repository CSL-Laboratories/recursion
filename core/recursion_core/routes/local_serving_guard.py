"""Offline validation of local serving options and loopback request authority."""

from __future__ import annotations

import ipaddress
import re
from copy import deepcopy
from dataclasses import dataclass

E_LSG_SCHEMA_PLUS_TOOLS = "E_LSG_SCHEMA_PLUS_TOOLS"
E_ROUTE_DUAL_CONSTRAINT = "E_ROUTE_DUAL_CONSTRAINT"
E_LSG_RUNTIME = "E_LSG_RUNTIME"
E_LSG_MLX_SERVER = "E_LSG_MLX_SERVER"
E_LSG_TP2_5090 = "E_LSG_TP2_5090"
E_LSG_SUB4BIT_TOOLS = "E_LSG_SUB4BIT_TOOLS"
E_LSG_KV_EVICT = "E_LSG_KV_EVICT"
E_LSG_W4A4KV4 = "E_LSG_W4A4KV4"
E_LSG_L0_KV_DTYPE = "E_LSG_L0_KV_DTYPE"
E_LOCAL_BIND_PUBLIC = "E_LOCAL_BIND_PUBLIC"
E_LOCAL_HOST_REBIND = "E_LOCAL_HOST_REBIND"


@dataclass(frozen=True)
class ServingConfig:
    runtime: str
    runtime_version: str = ""
    vllm_engine: str = "v1"
    gpu_model: str = ""
    gpu_count: int = 1
    tensor_parallel_size: int = 1
    weight_bits: int = 16
    act_bits: int = 16
    kv_bits: int = 16
    layer0_kv_dtype: str = "bf16"
    kv_eviction_permanent: bool = False
    kv_offload_enabled: bool = False
    speculative_drafter: str = ""
    speculative_vram_drafter: bool = False
    response_format: dict | None = None
    tools: tuple | list = ()
    supports_xgrammar2_tagdispatch: bool = False
    allow_two_pass_rewrite: bool = True
    bind_host: str = "127.0.0.1"
    host_header: str = "127.0.0.1"


@dataclass(frozen=True)
class TwoPassPlan:
    strategy: str
    pass1: dict
    pass2: dict


@dataclass(frozen=True)
class GuardDecision:
    ok: bool
    code: str | None = None
    detail: str = ""
    warnings: tuple[str, ...] = ()
    rewrite_plan: TwoPassPlan | None = None


class LocalServingGuardError(RuntimeError):
    def __init__(self, error_code: str, detail: str = ""):
        self.code, self.detail = error_code, detail
        super().__init__(error_code, detail)


def _loopback(value, *, allow_port):
    if not isinstance(value, str) or not value.isascii() or "%" in value:
        return False
    port = None
    if value.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:]+)\](?::([0-9]+))?", value)
        if not match or ":" not in match[1]:
            return False
        value, port = match.groups()
    elif value.count(":") == 1:
        value, port = value.split(":")
    if port is not None and not (allow_port and port.isdigit() and len(port) <= 5 and 0 < int(port) <= 65535):
        return False
    if value.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def validate_bind_and_host(bind_host: str, host_header: str) -> GuardDecision:
    if not _loopback(bind_host, allow_port=False):
        return GuardDecision(False, E_LOCAL_BIND_PUBLIC, "Bind to a loopback interface")
    if not _loopback(host_header, allow_port=True):
        return GuardDecision(False, E_LOCAL_HOST_REBIND, "Host must identify loopback")
    return GuardDecision(True)


def _dual(response_format, tools):
    return isinstance(response_format, dict) and response_format.get("type") == "json_schema" and bool(tools)


def check_dual_constraint(response_format, tools):
    if _dual(response_format, tools):
        raise LocalServingGuardError(E_ROUTE_DUAL_CONSTRAINT, "Separate tool use from schema output")


def _metal_supported(version):
    match = re.fullmatch(r"v?([0-9]{1,9})\.([0-9]{1,9})(?:\.([0-9]{1,9}))?", version)
    return bool(match and tuple(map(int, match.groups("0"))) >= (0, 28, 0))


def check(config: ServingConfig) -> GuardDecision:
    local = validate_bind_and_host(config.bind_host, config.host_header)
    if not local.ok:
        return local
    runtime = config.runtime
    if runtime == "mlx_lm.server":
        return GuardDecision(False, E_LSG_MLX_SERVER, "Unsupported MLX server")
    if (runtime not in ("sglang", "vllm", "vllm-metal")
            or runtime == "vllm" and config.vllm_engine.lower() != "v1"
            or runtime == "vllm-metal" and not _metal_supported(config.runtime_version)):
        return GuardDecision(False, E_LSG_RUNTIME, "Use SGLang, vLLM V1 or vLLM Metal >= 0.28.0")
    if any(type(v) is not int or v <= 0 for v in (config.gpu_count, config.tensor_parallel_size)):
        return GuardDecision(False, E_LSG_RUNTIME, "GPU count and tensor parallel size must be positive integers")
    if "5090" in config.gpu_model.lower() and config.gpu_count >= 2 and config.tensor_parallel_size == 2:
        return GuardDecision(False, E_LSG_TP2_5090, "Disable TP2 on dual RTX 5090")
    if config.tools and (type(config.weight_bits) is not int or config.weight_bits < 4):
        return GuardDecision(False, E_LSG_SUB4BIT_TOOLS, "Tools require at least four weight bits")
    if config.kv_eviction_permanent:
        return GuardDecision(False, E_LSG_KV_EVICT, "Use offload without permanent eviction")
    bits = (config.weight_bits, config.act_bits, config.kv_bits)
    if any(type(v) is not int or v <= 0 for v in bits) or max(bits) <= 4:
        return GuardDecision(False, E_LSG_W4A4KV4, "Increase weight, activation or KV precision")
    if config.layer0_kv_dtype.lower() != "bf16":
        return GuardDecision(False, E_LSG_L0_KV_DTYPE, "Layer zero requires bf16 KV")
    warnings = ()
    if config.speculative_vram_drafter and config.speculative_drafter.lower() not in ("suffixdecoding", "gaad"):
        warnings = ("Speculative decoding reserves extra VRAM for the drafter",)
    plan = None
    if _dual(config.response_format, config.tools):
        if config.supports_xgrammar2_tagdispatch:
            strategy = "xgrammar2_tagdispatch"
        elif config.allow_two_pass_rewrite:
            strategy = "two_pass"
        else:
            return GuardDecision(False, E_LSG_SCHEMA_PLUS_TOOLS, "Enable two-pass output", warnings)
        plan = TwoPassPlan(strategy, {"tools": deepcopy(list(config.tools)), "response_format": None},
                           {"response_format": deepcopy(config.response_format), "tools": [], "tool_choice": "none"})
    return GuardDecision(True, warnings=warnings, rewrite_plan=plan)
